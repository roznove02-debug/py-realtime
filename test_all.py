import asyncio
import struct
import unittest

from rtcp_protocol import (
    ReceptionReportBlock,
    ReceiverReport,
    SdesPacket,
    SenderReport,
    build_compound_rr_sdes,
    compute_fraction_lost,
    compute_rtcp_rtt_sec,
    ntp_to_compact32,
    parse_compound_rtcp,
    unix_ns_to_ntp,
)
from rtp_protocol import (
    RtpPacket,
    RtpParseError,
    SequenceUnwrapper,
    decode_rtp_packet,
    generate_sine_pcm16_frame,
    signed_ts_diff,
)
from tcp_parser import TcpParseError, parse_tcp_segment
from tcp_protocol import (
    Frame,
    FrameSizeError,
    InvalidFlagsError,
    MAX_BODY_LENGTH,
    OP_ECHO,
    UnexpectedEOFError,
    read_frame,
)
from udp_protocol import (
    MAX_UDP_PAYLOAD,
    UdpProbeError,
    UdpProbePacket,
    decode_udp_probe,
    parse_raw_udp_header,
)


class TestLab4Protocols(unittest.TestCase):
    def test_tcp_frame_roundtrip_and_limits(self) -> None:
        raw = Frame(request_id=42, code=OP_ECHO, flags=0, payload=b"\x00\xffhello").encode()

        async def _run():
            reader = asyncio.StreamReader()
            reader.feed_data(raw)
            reader.feed_eof()
            f1 = await read_frame(reader)
            f2 = await read_frame(reader)
            return f1, f2

        f1, f2 = asyncio.run(_run())
        self.assertIsNotNone(f1)
        self.assertEqual(f1.request_id, 42)
        self.assertEqual(f1.payload, b"\x00\xffhello")
        self.assertIsNone(f2)

    def test_tcp_oversized_and_truncated_frames(self) -> None:
        async def _run_cases():
            r_over = asyncio.StreamReader()
            r_over.feed_data(struct.pack("!I", MAX_BODY_LENGTH + 1))
            with self.assertRaises(FrameSizeError):
                await read_frame(r_over)

            r_eof_hdr = asyncio.StreamReader()
            r_eof_hdr.feed_data(b"\x00\x00")
            r_eof_hdr.feed_eof()
            with self.assertRaises(UnexpectedEOFError):
                await read_frame(r_eof_hdr)

            r_flags = asyncio.StreamReader()
            r_flags.feed_data(struct.pack("!IIBB", 6, 10, OP_ECHO, 0x04))
            with self.assertRaises(InvalidFlagsError):
                await read_frame(r_flags)

        asyncio.run(_run_cases())

    def test_raw_tcp_header_parser(self) -> None:
        opts = b"\x02\x04\x05\xb4\x04\x02\x01\x01"  # MSS=1460 + SACK + 2 NOP = 8 байт
        hdr = struct.pack("!HHIIBBHHH", 1234, 80, 100, 200, (7 << 4), 0x18, 32768, 0x1122, 0)
        parsed = parse_tcp_segment(hdr + opts + b"DATA")
        self.assertEqual(parsed.src_port, 1234)
        self.assertEqual(parsed.header_length, 28)
        self.assertTrue(parsed.flags["ACK"] and parsed.flags["PSH"])
        self.assertEqual(parsed.payload, b"DATA")

        with self.assertRaises(TcpParseError):
            parse_tcp_segment(b"short")

    # --- Тесты UDP (Задание B) ---
    def test_udp_probe_and_raw_udp_header(self) -> None:
        raw = UdpProbePacket(sequence=7, sent_ns=999, payload=b"X" * MAX_UDP_PAYLOAD).encode()
        pkt, ok = decode_udp_probe(raw)
        self.assertTrue(ok)
        self.assertEqual(pkt.sequence, 7)

        # Порча бита -> CRC невалиден
        bad = bytearray(raw)
        bad[-5] ^= 0x01
        _, ok_bad = decode_udp_probe(bytes(bad))
        self.assertFalse(ok_bad)

        with self.assertRaises(UdpProbeError):
            decode_udp_probe(b"BAD!" + raw[4:])

        raw_udp = struct.pack("!HHHH", 5000, 5200, 11, 0) + b"ABC"
        u_hdr = parse_raw_udp_header(raw_udp)
        self.assertEqual(u_hdr.length, 11)
        self.assertEqual(u_hdr.payload, b"ABC")

    # --- Тесты RTP (Задания C и D) ---
    def test_rtp_packet_options_and_wraparound(self) -> None:
        pcm = generate_sine_pcm16_frame(0)
        self.assertEqual(len(pcm), 320)

        pkt = RtpPacket(
            payload_type=96,
            sequence=65535,
            timestamp=0xFFFFFF80,
            ssrc=0xAABBCCDD,
            payload=pcm,
            marker=True,
            csrc=[0x11111111],
            extension=(0xBEDE, b"\x01\x02\x03\x04"),
            padding_len=4,
        )
        decoded = decode_rtp_packet(pkt.encode())
        self.assertTrue(decoded.marker)
        self.assertEqual(decoded.csrc, [0x11111111])
        self.assertEqual(decoded.extension, (0xBEDE, b"\x01\x02\x03\x04"))
        self.assertEqual(decoded.payload, pcm)

        # Разворачивание переполнения seq и timestamp
        uw = SequenceUnwrapper(65534)
        self.assertEqual([uw.unwrap(s) for s in [65534, 65535, 0, 1]], [65534, 65535, 65536, 65537])
        self.assertEqual(signed_ts_diff(0x00000020, 0xFFFFFF80), 160)

        with self.assertRaises(RtpParseError):
            decode_rtp_packet(b"\x00" * 12)  # неверная версия

    # --- Тесты RTCP (Задание E) ---
    def test_rtcp_compound_and_rtt(self) -> None:
        t_send = 1_700_000_000_000_000_000
        sec, frac = unix_ns_to_ntp(t_send)
        lsr = ntp_to_compact32(sec, frac)
        dlsr = int(0.020 * 65536)
        t_recv = t_send + 50_000_000  # 50 мс позже -> 20 мс DLSR + 30 мс RTT

        rtt = compute_rtcp_rtt_sec(t_recv, lsr, dlsr)
        self.assertIsNotNone(rtt)
        self.assertAlmostEqual(rtt, 0.030, places=3)

        self.assertEqual(compute_fraction_lost(100, 0, 90, 0), 25)  # 10% -> floor(256*0.1)=25

        rb = ReceptionReportBlock(
            source_ssrc=1,
            fraction_lost=25,
            cumulative_lost=-2,  # отрицательное число при дублях (signed 24-bit)
            extended_highest_seq=500,
            interarrival_jitter=32,
            lsr=lsr,
            dlsr=dlsr,
        )
        compound = build_compound_rr_sdes(
            ReceiverReport(ssrc=2, report_blocks=[rb]),
            SdesPacket(ssrc=2, cname="test@host"),
        )
        parsed = parse_compound_rtcp(compound)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[0].report_blocks[0].cumulative_lost, -2)
        self.assertEqual(parsed[1].cname, "test@host")

        sr_raw = SenderReport(ssrc=1, ntp_sec=sec, ntp_frac=frac, rtp_timestamp=160, packet_count=1, octet_count=320).encode()
        self.assertEqual(parse_compound_rtcp(sr_raw)[0].packet_count, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
