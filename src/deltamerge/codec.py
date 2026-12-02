"""Bounded Zstandard frames and predecessor-based binary patches."""

import ctypes as c
from ctypes.util import find_library

BLOCK_SIZE = 8 * 1024**2
PACK_SIZE = 16 * 1024**2
MAX_CATALOG = 128 * 1024**2


class FormatError(ValueError):
    """The repository is missing data or contains an invalid record."""


class Zstd:
    def __init__(self):
        library = find_library('zstd')
        if library is None:
            raise RuntimeError('libzstd is required')
        self.lib = c.CDLL(library)
        size, ptr, int32 = c.c_size_t, c.c_void_p, c.c_int
        signatures = {
            'ZSTD_createCCtx': (ptr,), 'ZSTD_createDCtx': (ptr,),
            'ZSTD_freeCCtx': (size, ptr), 'ZSTD_freeDCtx': (size, ptr),
            'ZSTD_compressBound': (size, size), 'ZSTD_isError': (c.c_uint, size),
            'ZSTD_getErrorName': (c.c_char_p, size),
            'ZSTD_compress': (size, ptr, size, ptr, size, int32),
            'ZSTD_CCtx_reset': (size, ptr, int32),
            'ZSTD_CCtx_setParameter': (size, ptr, int32, int32),
            'ZSTD_CCtx_refPrefix': (size, ptr, ptr, size),
            'ZSTD_DCtx_refPrefix': (size, ptr, ptr, size),
            'ZSTD_compress2': (size, ptr, ptr, size, ptr, size),
            'ZSTD_getFrameContentSize': (c.c_ulonglong, ptr, size),
            'ZSTD_decompressDCtx': (size, ptr, ptr, size, ptr, size),
        }
        for name, (returns, *args) in signatures.items():
            function = getattr(self.lib, name)
            function.restype = returns
            function.argtypes = args
        self.encoder = self.lib.ZSTD_createCCtx()
        self.decoder = self.lib.ZSTD_createDCtx()
        if not self.encoder or not self.decoder:
            self.close()
            raise MemoryError('cannot allocate Zstandard context')

    def close(self):
        self.lib.ZSTD_freeCCtx(self.encoder)
        self.lib.ZSTD_freeDCtx(self.decoder)
        self.encoder = self.decoder = None

    def checked(self, result):
        if self.lib.ZSTD_isError(result):
            raise FormatError(self.lib.ZSTD_getErrorName(result).decode())
        return result

    def compress(self, data, predecessor=b''):
        buffer = c.create_string_buffer(self.lib.ZSTD_compressBound(len(data)))
        if predecessor:
            # Session and parameters, compression level, window log, long-distance matching.
            self.checked(self.lib.ZSTD_CCtx_reset(self.encoder, 3))
            self.checked(self.lib.ZSTD_CCtx_setParameter(self.encoder, 100, 1))
            window = max(19, (len(predecessor) + len(data) - 1).bit_length())
            self.checked(self.lib.ZSTD_CCtx_setParameter(self.encoder, 101, window))
            if len(predecessor) >= 1024**2:
                self.checked(self.lib.ZSTD_CCtx_setParameter(self.encoder, 160, 1))
            self.checked(self.lib.ZSTD_CCtx_refPrefix(self.encoder, predecessor, len(predecessor)))
            result = self.lib.ZSTD_compress2(self.encoder, buffer, len(buffer), data, len(data))
        else:
            result = self.lib.ZSTD_compress(buffer, len(buffer), data, len(data), 1)
        return buffer[:self.checked(result)]

    def decompress(self, frame, limit, predecessor=b''):
        size = self.lib.ZSTD_getFrameContentSize(frame, len(frame))
        if size > limit:
            raise FormatError('invalid uncompressed frame length')
        buffer = c.create_string_buffer(size)
        self.checked(self.lib.ZSTD_DCtx_refPrefix(self.decoder, predecessor or None, len(predecessor)))
        written = self.checked(self.lib.ZSTD_decompressDCtx(self.decoder, buffer, size, frame, len(frame)))
        if written != size:
            raise FormatError('incomplete Zstandard frame')
        return buffer.raw
