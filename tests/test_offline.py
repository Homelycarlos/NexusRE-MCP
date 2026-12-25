"""Tests for core.offline_tools — pure-Python, zero-backend analysis helpers."""
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core import offline_tools as ot


class TestEntropy:
    def test_low_entropy_text(self):
        r = ot.shannon_entropy("AAAAAAAAAAAAAAAA")
        assert r["entropy"] < 1.0
        assert "low" in r["verdict"]

    def test_high_entropy_random(self):
        # 256 distinct byte values => entropy == 8.0
        data = " ".join(f"{b:02x}" for b in range(256))
        r = ot.shannon_entropy(data)
        assert r["entropy"] == 8.0
        assert "encrypted" in r["verdict"] or "compressed" in r["verdict"]

    def test_empty(self):
        assert "error" in ot.shannon_entropy("")


class TestIdentifyHash:
    def test_md5(self):
        r = ot.identify_hash("5d41402abc4b2a76b9719d911017c592")
        assert "MD5" in r["candidates"]

    def test_sha256(self):
        digest = "a" * 64
        r = ot.identify_hash(digest)
        assert "SHA-256" in r["candidates"]

    def test_bcrypt(self):
        r = ot.identify_hash("$2b$12$abcdefghijklmnopqrstuv")
        assert "bcrypt" in r["candidates"]


class TestDecodeString:
    def test_base64(self):
        r = ot.decode_string("aGVsbG8gd29ybGQ=", "base64")
        assert r["decoded"]["base64"] == "hello world"

    def test_hex(self):
        r = ot.decode_string("48 65 6c 6c 6f", "hex")
        assert r["decoded"]["hex"] == "Hello"

    def test_rot13(self):
        r = ot.decode_string("uryyb", "rot13")
        assert r["decoded"]["rot13"] == "hello"

    def test_unknown_method(self):
        r = ot.decode_string("####", "base64")
        assert "error" in r or "decoded" in r


class TestXorBrute:
    def test_recovers_single_byte_key(self):
        plain = b"the_secret_password"
        encoded = " ".join(f"{b ^ 0x5A:02x}" for b in plain)
        r = ot.xor_brute(encoded)
        texts = [c["text"] for c in r["candidates"]]
        assert "the_secret_password" in texts

    def test_empty(self):
        assert "error" in ot.xor_brute("")


class TestIdentifyConstant:
    def test_tea_delta(self):
        r = ot.identify_constant("0x9E3779B9")
        assert "TEA" in r["identified"]

    def test_crc32_poly(self):
        r = ot.identify_constant("0xEDB88320")
        assert "CRC32" in r["identified"]

    def test_md5_init(self):
        r = ot.identify_constant("0x67452301")
        assert "MD5" in r["identified"] or "SHA-1" in r["identified"]

    def test_unknown(self):
        r = ot.identify_constant("0x12345678")
        assert "No known" in r["identified"]

    def test_bad_input(self):
        assert "error" in ot.identify_constant("not_a_number")


class TestFileFormat:
    def test_pe(self):
        assert "PE" in ot.identify_file_format("4d5a9000")["format"]

    def test_elf(self):
        assert "ELF" in ot.identify_file_format("7f 45 4c 46")["format"]

    def test_png(self):
        assert "PNG" in ot.identify_file_format("89 50 4e 47 0d 0a 1a 0a")["format"]

    def test_zip(self):
        assert "ZIP" in ot.identify_file_format("50 4b 03 04")["format"]

    def test_unknown(self):
        assert ot.identify_file_format("00 11 22 33")["format"] == "unknown"

    def test_empty(self):
        assert "error" in ot.identify_file_format("")
