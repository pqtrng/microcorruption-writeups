# Tutorial

## Summary
The lock checks the password in `check_password` (at `4484`), but the function only counts the characters of the input. It never compares them with a stored secret, so any input of the right length is accepted.

## Recon
After the password is entered, `main` calls `check_password`, which starts at `4484`. The input is stored at `439c`, and `r15` holds this address when the function is called. When the function returns, `main` decides whether to unlock with `tst r15` / `jnz` at `4450`–`4452`, based on the value returned in `r15`.

## The bug
The loop at `4484`–`448c`:

- `4484: mov.b @r15, r14` loads one byte of input into `r14`.
- `4486: inc r15` moves to the next byte.
- `4488: inc r12` counts that byte.
- `448a: tst r14` and `448c: jnz` repeat until a null byte (`0x00`) is read.

`r14` is only used to detect the null terminator. It is never compared with any stored password.

The decision is made at `448e: cmp #0x9, r12` and `4492: jz`. If `r12 == 9`, the jump goes to `4498`, which sets `r15 = 1` (unlocked). Otherwise, `4494: clr r15` returns 0. The function never initializes `r12`, so the count starts from whatever value the caller left there.

## Exploit
Any input of exactly 8 non-null characters, followed by the null terminator (9 bytes in total), makes `r12` equal 9 and unlocks the lock. The characters themselves do not matter.

This count only reaches 9 if `r12` is 0 on entry, because the function never sets it. An 8-character input did unlock the lock, which is consistent with `r12` being 0 on entry.

## Fix (in C)
```c
#include <stddef.h>

#define SECRET_LEN 8

int check_password(const unsigned char *input, size_t input_len,
                   const unsigned char secret[SECRET_LEN]) {
    if (input_len != SECRET_LEN)
        return 0;                       /* length is not secret */

    unsigned char diff = 0;
    for (size_t i = 0; i < SECRET_LEN; i++)
        diff |= input[i] ^ secret[i];   /* no early return */

    return diff == 0;
}
```
The function must first check that the input has exactly `SECRET_LEN` bytes. Without this check, a longer input would be truncated and the correct password followed by extra bytes would still pass. The length is not a secret, so returning early here leaks nothing.

Then it must compare every byte of the input with the real secret and combine the differences. It must not return early on the first mismatch. An early return leaks timing: an attacker who measures how long the check takes learns how many leading characters were correct, and can guess one character at a time. The `diff |=` loop takes the same time for every input of the same length.

## What I learned
- `call` pushes the return address onto the stack (`sp` decreases), and `ret` pops it. The return value is in `r15`.
- `tst` and `cmp` update the group of flags in `sr` (C, Z, N, V), not just Z. For example, `tst` always sets C on the MSP430. `jz` and `jnz` read only the Z flag to choose a branch.
- A check that only counts characters is not a password check. Reading the assembly, not just the behavior, shows that `r14` is never compared with stored data.
- An uninitialized register (`r12`) is a code smell, even when it happens to hold the right value.
