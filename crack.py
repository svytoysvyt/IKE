#!/usr/bin/env python3
import argparse
import hashlib
import hmac
import itertools
import string
import sys
import time

# ---------------------------------------------------------------------------
# Алфавиты, соответствующие символам маски
# ---------------------------------------------------------------------------
MASK_ALPHABETS = {
    "a": string.ascii_letters + string.digits,
    "d": string.digits,
    "l": string.ascii_lowercase,
    "u": string.ascii_uppercase,
}

# Сопоставление длины дайджеста (в байтах) алгоритму хеширования/PRF.
# Для IKEv1 Aggressive Mode + PSK это MD5 (16 байт) или SHA1 (20 байт).
HASH_LEN_TO_ALGO = {
    16: ("md5", hashlib.md5),
    20: ("sha1", hashlib.sha1),
}

PROGRESS_INTERVAL = 0.5  # секунд между обновлениями статуса в консоли


class Task:
    """Разобранное тестовое задание (одна строка из файла, сделанного gen.py)."""

    __slots__ = (
        "ni", "nr", "gx", "gy", "ci", "cr", "sai", "idi", "target_hash",
        "algo_name", "digestmod",
    )

    def __init__(self, line: str):
        parts = line.strip().split("*")
        if len(parts) != 9:
            raise ValueError(
                f"ожидалось 9 полей через '*', получено {len(parts)}"
            )
        try:
            (self.ni, self.nr, self.gx, self.gy,
             self.ci, self.cr, self.sai, self.idi,
             target_hash) = (bytes.fromhex(p) for p in parts)
        except ValueError as exc:
            raise ValueError(f"не удалось разобрать hex-поле: {exc}") from exc

        self.target_hash = target_hash

        hash_len = len(self.target_hash)
        if hash_len not in HASH_LEN_TO_ALGO:
            raise ValueError(
                f"не удалось определить алгоритм хеширования по длине "
                f"HASH ({hash_len} байт); поддерживаются MD5 (16 байт) "
                f"и SHA1 (20 байт)"
            )
        self.algo_name, self.digestmod = HASH_LEN_TO_ALGO[hash_len]

    @property
    def skeyid_data(self) -> bytes:
        """Ni_b | Nr_b — данные для вычисления SKEYID."""
        return self.ni + self.nr

    @property
    def hash_data(self) -> bytes:
        """g^xi | g^xr | CKY-I | CKY-R | SAi_b | IDii_b — данные для HASH_I."""
        return self.gx + self.gy + self.ci + self.cr + self.sai + self.idi


def load_task(path: str) -> Task:
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                return Task(line)
    raise ValueError("файл задания пуст")


def parse_mask(mask: str):
    """Возвращает список алфавитов — по одному на символ пароля."""
    if not mask:
        raise ValueError("маска не может быть пустой")
    alphabets = []
    for pos, ch in enumerate(mask, 1):
        if ch not in MASK_ALPHABETS:
            raise ValueError(
                f"неизвестный символ маски '{ch}' в позиции {pos}; "
                f"допустимы: {', '.join(sorted(MASK_ALPHABETS))}"
            )
        alphabets.append(MASK_ALPHABETS[ch])
    return alphabets


def try_password(password: str, task: Task) -> bool:
    """Проверяет один кандидат пароля против целевого HASH_I."""
    key = password.encode("utf-8")
    skeyid = hmac.new(key, task.skeyid_data, task.digestmod).digest()
    candidate_hash = hmac.new(skeyid, task.hash_data, task.digestmod).digest()
    return hmac.compare_digest(candidate_hash, task.target_hash)


def format_eta(seconds: float) -> str:
    if seconds != seconds or seconds == float("inf"):  # NaN или inf
        return "?"
    seconds = int(seconds)
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


def fmt_int(n: int) -> str:
    return f"{n:,}".replace(",", " ")


def crack(task: Task, mask: str) -> bool:
    """Выполняет перебор. Возвращает True, если пароль найден."""
    alphabets = parse_mask(mask)
    total = 1
    for a in alphabets:
        total *= len(a)

    print(f"[*] Алгоритм хеширования (определён по длине HASH): "
          f"{task.algo_name.upper()}")
    print(f"[*] Маска: {mask} (длина пароля: {len(mask)})")
    print(f"[*] Размер пространства перебора: {fmt_int(total)}")
    print("[*] Запуск перебора...")

    start = time.time()
    last_print = start
    attempts = 0
    found_password = None

    try:
        for combo in itertools.product(*alphabets):
            password = "".join(combo)
            attempts += 1

            if try_password(password, task):
                found_password = password
                break

            now = time.time()
            if now - last_print >= PROGRESS_INTERVAL:
                elapsed = now - start
                speed = attempts / elapsed if elapsed > 0 else 0.0
                percent = attempts / total * 100
                remaining = (total - attempts) / speed if speed > 0 else float("inf")
                sys.stdout.write(
                    f"\r[*] Проверено: {fmt_int(attempts)} / {fmt_int(total)} "
                    f"({percent:6.2f}%) | текущий: {password} | "
                    f"скорость: {fmt_int(int(speed))} парол/с | "
                    f"осталось: {format_eta(remaining)}   "
                )
                sys.stdout.flush()
                last_print = now
    except KeyboardInterrupt:
        print("\n[!] Перебор прерван пользователем.")
        sys.exit(130)

    elapsed = time.time() - start
    sys.stdout.write("\n")

    if found_password is not None:
        print(f"[+] РЕЗУЛЬТАТ: пароль найден -> {found_password}")
        print(f"[+] Проверено паролей: {fmt_int(attempts)}")
        print(f"[+] Затрачено времени: {elapsed:.2f} с")
        return True

    print("[-] РЕЗУЛЬТАТ: пароль не найден в заданном пространстве перебора.")
    print(f"[-] Проверено паролей: {fmt_int(attempts)}")
    print(f"[-] Затрачено времени: {elapsed:.2f} с")
    return False


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="Восстановление PSK для IKEv1 Aggressive Mode по маске "
                     "перебора"
    )
    parser.add_argument(
        "-m", "--mask",
        required=True,
        help="маска перебора: a=латиница+цифры, d=цифры, "
             "l=строчные латинские, u=заглавные латинские "
             "(например, aaadd)",
    )
    parser.add_argument(
        "file",
        help="файл с заданием (строка Ni*Nr*g_x*g_y*Ci*Cr*SAi*IDi*HASH "
             "в hex), сформированный gen.py",
    )
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)

    try:
        task = load_task(args.file)
    except (OSError, ValueError) as exc:
        print(f"[!] Ошибка чтения файла задания: {exc}", file=sys.stderr)
        return 1

    try:
        found = crack(task, args.mask)
    except ValueError as exc:
        print(f"[!] Ошибка маски: {exc}", file=sys.stderr)
        return 1

    return 0 if found else 2


if __name__ == "__main__":
    sys.exit(main())
