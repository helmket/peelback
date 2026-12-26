"""CryptoAPI (advapi32) on guest memory: MD5 and SHA hashes, RC4 and AES keys.

Protectors and custom loaders decrypt themselves through these calls, so they have to produce real output.
"""

import hashlib
import struct

from unpack_unicorn_ext import HOST_CHUNK, check_deadline, guest_chunks

DWORD = 0xFFFFFFFF
HASHES = {0x8003: "md5", 0x8004: "sha1", 0x800C: "sha256", 0x800D: "sha384", 0x800E: "sha512"}
AES_BITS = {0x660E: 128, 0x660F: 192, 0x6610: 256}
RC4 = 0x6801
NTE_BAD_UID, NTE_BAD_KEY, NTE_BAD_ALGID, NTE_BAD_DATA = 0x80090001, 0x80090003, 0x80090008, 0x80090005
CRYPT_NO_SALT = 0x10
KP_IV, KP_MODE, MODE_CBC, MODE_ECB = 1, 4, 1, 2


class Rc4:
    block = 1

    def __init__(self, key):
        self.key = key
        self.reset()

    def reset(self):
        self.state, self.i, self.j = list(range(256)), 0, 0
        j = 0
        for i in range(256):
            j = (j + self.state[i] + self.key[i % len(self.key)]) & 0xFF
            self.state[i], self.state[j] = self.state[j], self.state[i]

    def crypt(self, data, encrypt=False):
        state, i, j = self.state, self.i, self.j
        out = bytearray(data)
        for n, value in enumerate(out):
            if not n & 0x3FFF:
                check_deadline()
            i = (i + 1) & 0xFF
            a = state[i]
            j = (j + a) & 0xFF
            state[i] = b = state[j]
            state[j] = a
            out[n] = value ^ state[(a + b) & 0xFF]
        self.i, self.j = i, j
        return bytes(out)


def _double(value):
    return (value << 1 ^ (0x11B if value & 0x80 else 0)) & 0xFF


def _multiply(a, b):
    result = 0
    while b:
        if b & 1:
            result ^= a
        a, b = _double(a), b >> 1
    return result


def _boxes():
    forward = [0x63] * 256
    p = q = 1
    while True:
        p = p ^ _double(p)
        q ^= q << 1
        q ^= q << 2
        q = (q ^ q << 4) & 0xFF
        if q & 0x80:
            q ^= 0x09
        forward[p] = q ^ (q << 1 | q >> 7) & 0xFF ^ (q << 2 | q >> 6) & 0xFF ^ (q << 3 | q >> 5) & 0xFF ^ (
            q << 4 | q >> 4) & 0xFF ^ 0x63
        if p == 1:
            break
    inverse = [0] * 256
    for index, value in enumerate(forward):
        inverse[value] = index
    return bytes(forward), bytes(inverse)


SBOX, INVERSE_SBOX = _boxes()
MIX = {factor: bytes(_multiply(value, factor) for value in range(256)) for factor in (2, 3, 9, 11, 13, 14)}
UNMIX = {factor: bytes(MIX[factor][value] for value in INVERSE_SBOX) for factor in (9, 11, 13, 14)}


class Aes:
    block = 16

    def __init__(self, key):
        self.iv, self.mode = bytes(16), MODE_CBC
        words = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
        size, constant = len(words), 1
        self.rounds = size + 6
        for index in range(size, 4 * (self.rounds + 1)):
            word = list(words[-1])
            if index % size == 0:
                word = [SBOX[b] for b in word[1:] + word[:1]]
                word[0] ^= constant
                constant = _double(constant)
            elif size > 6 and index % size == 4:
                word = [SBOX[b] for b in word]
            words.append([a ^ b for a, b in zip(words[index - size], word)])
        self.keys = [sum(words[i:i + 4], []) for i in range(0, len(words), 4)]
        self.reset()

    def reset(self):
        self.chain = self.iv

    def _decrypt_blocks(self, data):
        """Decrypt whole blocks at once. Each of the 16 byte positions is handled as one long column.

        A payload can be tens of megabytes, which a loop over single blocks would need minutes for.
        """
        count = len(data) // 16
        ones = int.from_bytes(b"\1" * count, "little")

        def column(value):
            return value.to_bytes(count, "little")

        def number(column):
            return int.from_bytes(column, "little")

        state = [column(number(data[i::16]) ^ ones * self.keys[-1][i]) for i in range(16)]
        for key in self.keys[-2:0:-1]:
            state = [state[(i - 4 * (i % 4)) % 16] for i in range(16)]
            mixed = []
            for i in range(16):
                row, total = i & ~3, 0
                for j in range(4):
                    factor = (14, 11, 13, 9)[(j - i) % 4]
                    total ^= number(state[row + j].translate(UNMIX[factor])) ^ ones * MIX[factor][key[row + j]]
                mixed.append(column(total))
            state = mixed
        out = bytearray(16 * count)
        for i in range(16):
            out[i::16] = column(number(state[(i - 4 * (i % 4)) % 16].translate(INVERSE_SBOX)) ^ ones * self.keys[0][i])
        return bytes(out)

    def _encrypt_block(self, block):
        state = [a ^ b for a, b in zip(block, self.keys[0])]
        m2, m3 = MIX[2], MIX[3]
        for number in range(1, self.rounds + 1):
            state = [SBOX[state[(i + 4 * (i % 4)) % 16]] for i in range(16)]
            if number < self.rounds:
                mixed = []
                for c in range(0, 16, 4):
                    a, b, d, e = state[c:c + 4]
                    mixed += [m2[a] ^ m3[b] ^ d ^ e, a ^ m2[b] ^ m3[d] ^ e, a ^ b ^ m2[d] ^ m3[e], m3[a] ^ b ^ d ^ m2[e]]
                state = mixed
            state = [a ^ b for a, b in zip(state, self.keys[number])]
        return bytes(state)

    def crypt(self, data, encrypt=False):
        data = data[:len(data) & ~15]
        if not data:
            return b""
        if not encrypt:
            out = bytearray()
            for start in range(0, len(data), HOST_CHUNK):
                check_deadline()
                chunk = data[start:start + HOST_CHUNK]
                plain = self._decrypt_blocks(chunk)
                if self.mode != MODE_ECB:
                    before, self.chain = self.chain + chunk[:-16], chunk[-16:]
                    plain = (int.from_bytes(plain, "little") ^ int.from_bytes(before, "little")).to_bytes(len(chunk), "little")
                out += plain
            return bytes(out)
        out = bytearray()
        for start in range(0, len(data), 16):
            if not start & 0xFFF:
                check_deadline()
            block = data[start:start + 16]
            if self.mode == MODE_ECB:
                out += self._encrypt_block(block)
            else:
                self.chain = self._encrypt_block(bytes(a ^ b for a, b in zip(block, self.chain)))
                out += self.chain
        return bytes(out)


def derive_key(digest, algorithm, size):
    """CryptDeriveKey: the hash itself, or the documented 0x36/0x5C expansion when AES needs it."""
    if algorithm in AES_BITS and len(digest) <= 20:
        padded = digest.ljust(64, b"\0")
        kind = "md5" if len(digest) == 16 else "sha1"
        digest = b"".join(hashlib.new(kind, bytes(b ^ pad for b in padded)).digest() for pad in (0x36, 0x5C))
    return digest[:size]


def crypt_guest(cipher, mu, address, size, encrypt=False, padding=0):
    """Read and transform the guest buffer in bounded blocks before writing the result."""
    out = bytearray()
    for chunk in guest_chunks(mu, address, size):
        if padding and len(out) + len(chunk) == size:
            chunk += bytes([padding]) * padding
            padding = 0
        out += cipher.crypt(bytes(chunk), encrypt)
    if padding:
        out += cipher.crypt(bytes([padding]) * padding, encrypt)
    return bytes(out)


def hash_guest(digest, mu, address, size):
    for chunk in guest_chunks(mu, address, size & DWORD):
        digest.update(chunk)


class CryptoApi:
    NAMES = {name: count for name, count in (
        ("CryptAcquireContextA", 5), ("CryptAcquireContextW", 5), ("CryptReleaseContext", 2),
        ("CryptCreateHash", 5), ("CryptHashData", 4), ("CryptDestroyHash", 1), ("CryptGetHashParam", 5),
        ("CryptDeriveKey", 5), ("CryptImportKey", 6), ("CryptDestroyKey", 1), ("CryptSetKeyParam", 4),
        ("CryptDecrypt", 6), ("CryptEncrypt", 7), ("CryptGenRandom", 3))}

    def __init__(self, mu, pointer_size, win32, read_text, note):
        self.mu, self.pointer_size, self.win32, self.read_text = mu, pointer_size, win32, read_text
        self.note = note  # Says in the run's log what is not modeled.
        self.objects, self.made = {}, 0
        self.used = {}

    def _new(self, value, pointer):
        self.made += 1
        handle = 0x00580000 + 0x10 * self.made
        self.objects[handle] = value
        self.mu.mem_write(pointer, handle.to_bytes(self.pointer_size, "little"))
        return 1

    def _read(self, address, size):
        return bytes(self.mu.mem_read(address, size & DWORD)) if size & DWORD else b""

    def _long(self, address):
        return struct.unpack("<I", self.mu.mem_read(address, 4))[0]

    def handle(self, name, a):
        """Return the API result, or None when this module does not model the call."""
        if name not in self.NAMES:
            return None
        self.used[name] = self.used.get(name, 0) + 1
        if name.startswith("CryptAcquire"):
            return self._CryptAcquireContext(a, name.endswith("W"))
        return getattr(self, "_" + name)(a)

    def _CryptAcquireContext(self, a, wide):
        provider = self.read_text(a[2], wide) if a[2] else ""
        # The Base provider derives 40-bit keys padded with zero salt. Later providers default to 128 bits.
        return self._new({"base": "Base Cryptographic Provider" in provider}, a[0])

    def _CryptReleaseContext(self, a):
        self.objects.pop(a[0], None)
        return 1

    _CryptDestroyKey = _CryptDestroyHash = _CryptReleaseContext

    def _CryptCreateHash(self, a):
        if a[1] & DWORD not in HASHES:
            return self.win32.fail(NTE_BAD_ALGID)
        return self._new(hashlib.new(HASHES[a[1] & DWORD]), a[4])

    def _CryptHashData(self, a):
        if a[0] not in self.objects:
            return self.win32.fail(6)
        hash_guest(self.objects[a[0]], self.mu, a[1], a[2])
        return 1

    def _CryptGetHashParam(self, a):
        digest = self.objects[a[0]].digest() if a[0] in self.objects else None
        if digest is None:
            return self.win32.fail(6)
        value = {2: digest, 4: struct.pack("<I", len(digest))}.get(a[1] & DWORD)
        if value is None:
            return self.win32.fail(NTE_BAD_DATA)
        room = self._long(a[3])
        self.mu.mem_write(a[3], struct.pack("<I", len(value)))
        if a[2]:
            if room < len(value):
                return self.win32.fail(234)
            self.mu.mem_write(a[2], value)
        return 1

    def _key(self, algorithm, key, pointer, base=False):
        if algorithm == RC4:
            if base and len(key) == 5:
                key += bytes(11)
            return self._new(Rc4(key), pointer)
        if algorithm in AES_BITS and len(key) * 8 == AES_BITS[algorithm]:
            return self._new(Aes(key), pointer)
        return self.win32.fail(NTE_BAD_ALGID)

    def _CryptDeriveKey(self, a):
        algorithm, base = a[1] & DWORD, self.objects.get(a[0], {}).get("base", False)
        if a[2] not in self.objects:
            return self.win32.fail(6)
        size = (a[3] >> 16 & 0xFFFF) // 8 or AES_BITS.get(algorithm, 40 if base else 128) // 8
        salted = base and not a[3] & CRYPT_NO_SALT
        return self._key(algorithm, derive_key(self.objects[a[2]].digest(), algorithm, size), a[4], salted)

    def _CryptImportKey(self, a):
        blob = self._read(a[1], min(a[2] & DWORD, 4096))
        if len(blob) < 12 or blob[0] != 8:  # Only PLAINTEXTKEYBLOB carries a usable symmetric key.
            return self.win32.fail(NTE_BAD_DATA)
        algorithm, size = struct.unpack_from("<II", blob, 4)
        return self._key(algorithm, blob[12:12 + size], a[5])

    def _CryptSetKeyParam(self, a):
        key = self.objects.get(a[0])
        if isinstance(key, Aes):
            if a[1] == KP_IV:
                key.iv = self._read(a[2], 16)
                key.reset()
            elif a[1] == KP_MODE:
                mode = self._long(a[2])
                if mode not in (MODE_CBC, MODE_ECB):
                    self.note(f"CryptSetKeyParam: cipher mode {mode} is not modeled")
                    return self.win32.fail(NTE_BAD_DATA)
                key.mode = mode
        return 1 if key is not None else self.win32.fail(6)

    def _CryptDecrypt(self, a):
        key = self.objects.get(a[0])
        if key is None:
            return self.win32.fail(NTE_BAD_KEY)
        size = self._long(a[5])
        plain = crypt_guest(key, self.mu, a[4], size)
        if a[2]:
            key.reset()
            if key.block > 1 and plain:
                padding = plain[-1]
                if not 1 <= padding <= key.block or plain[-padding:] != bytes([padding]) * padding:
                    self.mu.mem_write(a[4], plain)
                    return self.win32.fail(NTE_BAD_DATA)
                self.mu.mem_write(a[4], plain)
                self.mu.mem_write(a[5], struct.pack("<I", len(plain) - padding))
                return 1
        self.mu.mem_write(a[4], plain)
        return 1

    def _CryptEncrypt(self, a):
        key = self.objects.get(a[0])
        if key is None:
            return self.win32.fail(NTE_BAD_KEY)
        size = self._long(a[5])
        padding = key.block - size % key.block if a[2] and key.block > 1 else 0
        if a[4]:
            if (a[6] & DWORD) < size + padding:
                self.mu.mem_write(a[5], struct.pack("<I", size + padding))
                return self.win32.fail(234)
            self.mu.mem_write(a[4], crypt_guest(key, self.mu, a[4], size, encrypt=True, padding=padding))
        self.mu.mem_write(a[5], struct.pack("<I", size + padding))
        if a[2]:
            key.reset()
        return 1

    def _CryptGenRandom(self, a):
        # Repeatable output keeps two runs of the same sample identical.
        self.mu.mem_write(a[2], hashlib.sha256(struct.pack("<I", self.used["CryptGenRandom"])).digest()
                          .ljust(a[1] & 0xFFFF, b"\x5a")[:a[1] & 0xFFFF])
        return 1
