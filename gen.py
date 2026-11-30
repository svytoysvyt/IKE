#!/usr/bin/env python3
import argparse
import hashlib
import hmac
import sys

# ---------------------------------------------------------------------------
# Поддерживаемые алгоритмы хеширования (используются одновременно как PRF
# и определяют длину итогового HASH_I)
# ---------------------------------------------------------------------------
HASH_ALGOS = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
}

# ---------------------------------------------------------------------------
# Зафиксированные данные обмена (не зависят ни от пароля, ни от алгоритма
# хеширования — одинаковы при любом запуске). Длины полей соответствуют
# типичным значениям реального ISAKMP Aggressive Mode обмена:
#   Ni, Nr   — нонсы инициатора/респондера, 20 байт
#   g_x, g_y — публичные DH-значения (группа MODP1024), 128 байт
#   Ci, Cr   — ISAKMP cookie инициатора/респондера, 8 байт
#   SAi      — тело payload предложения SA инициатора (SAi_b)
#   IDi      — тело payload идентификации инициатора (IDii_b)
# ---------------------------------------------------------------------------

# Нонс инициатора Ni_b (20 байт)
FIXED_NI = bytes.fromhex(
    "b667d56d8ae4dc6f51498f4eca4ff14090bd0d17"
)

# Нонс респондера Nr_b (20 байт)
FIXED_NR = bytes.fromhex(
    "01ce091479b508fc584747d83b8a4eaedbb6f161"
)

# Публичное DH-значение инициатора g^xi (группа MODP1024, 128 байт)
FIXED_GX = bytes.fromhex(
    "c812fabc63d1d93ff0d3042d8da5a6be4a9142be04fe991423a10b4aa1b5ffc"
    "17019d1757f459117c8b2d2fb9f82a532dde0197d2509fa7402b571f295231e"
    "f952060b23543f05964c7eb8cb2f06a7607e77a17e0e30ee21a02e70f7e8d7c"
    "85f1b953cb36df354b93684be77152fb57a66b62c80f3244ac6e2a43aae2685"
    "6f90"
)

# Публичное DH-значение респондера g^xr (128 байт)
FIXED_GY = bytes.fromhex(
    "e042475a6f3557e882727ec9b86b8de5f0d3b73346aeee499ca076de4f5f897"
    "05a9ca165db0b0be6d712ee24fe4ce72d28cd4fb0dad15c7a0b0a52e4695911f"
    "9a85e33937a5b25dc46ee998fda5426d436f1de7b88e5fb6bdbd4a48fe6089c1"
    "0ccb2ff3733bb681a1397f3864ff8cc850f699d50f6774d8b83d6d90b6474995"
    "b"
)

# Cookie инициатора CKY-I (8 байт)
FIXED_CI = bytes.fromhex("e12743272396bd77")

# Cookie респондера CKY-R (8 байт)
FIXED_CR = bytes.fromhex("280f21cf2edce29d")

# Тело предложения SAi_b (фиксированный пример сериализованного предложения
# с одним transform'ом: DES-CBC / согласованный hash / PSK auth / group 2)
FIXED_SAI = bytes.fromhex(
    "cefd064bb22581ebda3e54c5fccb847aad2182d57a44ec962da471be386035b"
    "bac0ce04750dae91b20ad46e8"
)

# Тело payload идентификации IDii_b
# (ID_IPV4_ADDR=1, protocol=0, port=0, адрес 192.168.56.10)
FIXED_IDI = bytes.fromhex("01000000c0a8380a")


def prf(key: bytes, data: bytes, digestmod) -> bytes:
    """PRF по умолчанию — HMAC(key, data) на выбранном алгоритме хеширования."""
    return hmac.new(key, data, digestmod).digest()


def compute_hash_i(password: bytes, algo_name: str) -> bytes:
    """
    Вычисляет HASH_I согласно RFC 2409 для Aggressive Mode + PSK:
        SKEYID = prf(password, Ni_b | Nr_b)
        HASH_I = prf(SKEYID, g^xi | g^xr | CKY-I | CKY-R | SAi_b | IDii_b)
    """
    digestmod = HASH_ALGOS[algo_name]

    skeyid = prf(password, FIXED_NI + FIXED_NR, digestmod)

    hash_i = prf(
        skeyid,
        FIXED_GX + FIXED_GY + FIXED_CI + FIXED_CR + FIXED_SAI + FIXED_IDI,
        digestmod,
    )
    return hash_i


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Генератор тестовых заданий для восстановления PSK "
                     "в IKEv1 Aggressive Mode"
    )
    parser.add_argument(
        "-m", "--mode",
        choices=sorted(HASH_ALGOS),
        required=True,
        help="алгоритм хеширования / PRF: md5 или sha1",
    )
    parser.add_argument(
        "-p", "--password",
        required=True,
        help="preshared key (PSK), который должен быть восстановлен "
             "последующим модулем (тестовый 'правильный ответ')",
    )
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    hash_i = compute_hash_i(args.password.encode("utf-8"), args.mode)

    fields = [
        FIXED_NI, FIXED_NR, FIXED_GX, FIXED_GY,
        FIXED_CI, FIXED_CR, FIXED_SAI, FIXED_IDI, hash_i,
    ]
    print("*".join(f.hex() for f in fields))
    return 0


if __name__ == "__main__":
    sys.exit(main())
