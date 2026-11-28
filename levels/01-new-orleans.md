# New Orleans

## Summary
`check_password` (at `44bc`) compares the input byte by byte with a fixed value that `create_password` (at `447e`) writes to `0x2400`–`0x2407` before the prompt. Because that value is a constant in the code, the password can be read from the disassembly without testing the lock.

## Recon
From the disassembly, with the first step checked in the debugger:

- `main` (`4438`) calls `create_password` at `443c`, prints "Enter the password to continue", then calls `get_password` at `444a`. In the debugger, the prompt appears after `create_password` has run, and `0x2400`–`0x2407` holds the eight bytes it writes.
- `main` first subtracts 100 bytes from `sp` (`add #0xff9c, sp` at `4438`). `get_password` (`44b2`) then calls `getsn` with a maximum of `0x64` (100) bytes, using `sp` as the buffer.
- `main` calls `check_password` at `4450` with the buffer in `r15`. `tst r15` at `4454` and `jnz` at `4456` choose between "Access Granted!" (`4462`) and "Invalid password; try again." (`4458`). On success, `main` calls `unlock_door` at `446a`.

## The bug
`create_password` writes eight bytes to `0x2400`–`0x2407`: seven characters, then a null. Each byte is an immediate constant in an instruction (`mov.b #0x..., 0x..(r15)`), so the value is part of the binary.

`check_password` loops with `r14` from 0 to 7:

- `44be: mov r15, r13` and `44c0: add r14, r13` set `r13` to `input + r14`.
- `44c2: cmp.b @r13, 0x2400(r14)` computes `mem[0x2400 + r14] - input[r14]`.
- `44c6: jnz` leaves with `r15 = 0` at the first mismatch.
- `44ca: cmp #0x8, r14` and `44cc: jnz` repeat the loop for eight bytes.

The eighth comparison is against `0x2407`, which is the null. So the check is an exact match: the input must be the seven characters followed by a null. The comparison logic is correct. The problem is that the expected value is a constant in the code, so it is not secret. The early return at `44c6` also leaks timing, but that matters less when the value can already be read.

## Exploit
Any input that matches the seven-character value written by `create_password`, followed by a null terminator. The value comes from the code, so it can be read from `create_password` without testing. I also read it from the running lock: `0x2400`–`0x2407` in the Live Memory Dump after `create_password` has run, with a breakpoint at `4454` to check `r15` after `check_password` returns.

## Fix (in C)
The expected value must not be a constant in the firmware. A random secret for each device stops the attack "read the firmware once and open every lock". It does not stop someone with a debugger, because a plaintext secret in memory can still be read at runtime, exactly as `0x2400` was read here.

So the lock should never store the password in plaintext. It should store only a salted hash, hash the input with the same salt, and compare the two hashes without returning early. Another option is to do the comparison inside an HSM and lock the debug port.

```c
#include <stddef.h>
#include <stdint.h>

#define HASH_LEN 32

/* salt and stored_hash are provisioned per device; the plaintext is never stored */
int check_password(const uint8_t *input, size_t input_len,
                   const uint8_t salt[HASH_LEN], const uint8_t stored_hash[HASH_LEN]) {
    uint8_t h[HASH_LEN];
    hash_with_salt(input, input_len, salt, h);   /* the device's KDF */

    uint8_t diff = 0;
    for (size_t i = 0; i < HASH_LEN; i++)
        diff |= h[i] ^ stored_hash[i];           /* no early return */

    return diff == 0;
}
```

`create_password` should also stop writing a fixed value.

## What I learned
- `call` pushes the return address onto the stack, and `ret` pops it. The return value is in `r15`.
- `cmp src, dst` computes `dst - src` and updates the flag group in `sr`. `jnz` reads only the Z flag.
- Immediate values in an instruction are part of the binary. Anyone with the firmware can read them.
- A check can be logically correct and still be broken if its expected value is stored in the code.
- In the memory dump, the ASCII column shows `.` for bytes that cannot be printed, but a real period also shows as `.`. Read the hex, do not copy the right-hand column.
- Set a breakpoint right after a `call` (here `4454`) to read the result in `r15`.
- When the check fails, `r14` still holds the index of the first wrong byte, because the jump at `44c6` skips `inc r14`.
