# Weapon Spike v0.4 (THROWAWAY diagnostic)

Not the real mod. A small AML mod for GTA SA 2.10 (arm64) that only **reads** the game's weapon table
and symbol names, then writes text files. It hooks and patches nothing.

v0.3 showed the game keeps its weapon table on the heap, not where the symbol says. v0.4 reads the real
table through the pointer the game's own `GetWeaponInfo` returns (every read is checked against the
process memory map first), dumps the machine code of the weapon functions so they can be studied offline,
and lists the other mod libraries loaded in the game.

## Build it

Same as before: put everything from this folder in your GitHub repository (replace the old files,
keep the hidden `.github` folder), run **Actions > Build weapon spike (arm64) > Run workflow**,
download the artifact `weaponspike-arm64`, and take `libweaponspike.so` from it.

If the build fails, send me the red error lines from the log.

## Install and run

1. Replace the old `libweaponspike.so` in the game's `mods` folder with the new one.
2. Start the game and **load a save so you are standing in the game world**. The report is written
   by itself as soon as the weapon table is readable (normally within a minute of loading). If it
   is not, a snapshot is written after 2.5 minutes anyway.
3. Send me `weapon_table.txt` from `/sdcard/Documents/AMLModLogs/net.weaponspike.diag/`.
   It is ready when its last line says `=== done ===` (or `snapshot done`).
   (`script_symbols.txt` is the same as before; no need to resend it.)

## What it does not do

- No hooks, no memory writes, no weapon changes, no changes to saves.
- Remove `libweaponspike.so` from the mods folder to uninstall it.

## Files

- `jni/main.cpp` - AML entry point.
- `jni/elfscan.cpp/.h` - reads the symbol tables of `libGTASA.so`.
- `jni/tabledump.cpp/.h` - prints raw tables and code as text; never follows a pointer outside the library.
- `jni/safemem.cpp/.h` - checks that memory is readable (via the process memory map) before it is read.
- `jni/mod/` - AML's own headers (MIT license, see `LICENSE-AML-MIT.txt`).
- `tools/` - desktop tests for the helpers (not part of the Android build).
