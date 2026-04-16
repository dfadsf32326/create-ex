#!/usr/bin/env python3
"""Direct lldb-based key extraction for macOS WeChat"""

import lldb
import sys
import struct

def find_wechat_pid():
    """Find WeChat process PID"""
    target = lldb.SBTarget()
    for proc in lldb.SBProcess(target):
        if "WeChat" in proc.name or "微信" in proc.name:
            return proc.GetProcessID()
    return None

def extract_key():
    debugger = lldb.SBDebugger.Create()
    debugger.SetAsync(False)

    # Find WeChat process
    error = lldb.SBError()
    listener = lldb.SBListener("key_finder")
    process = debugger.AttachToProcessWithID(listener, 9232, error)  # We know PID 9232

    if error.Fail():
        print(f"Attach failed: {error.GetCString()}")
        return None

    print("Attached to process, searching memory...")

    found_keys = []

    # Iterate through memory regions
    regions = process.GetMemoryRegions()
    for i in range(min(regions.GetSize(), 300)):
        region = lldb.SBMemoryRegionInfo()
        regions.GetMemoryRegionAtIndex(i, region)

        if not region.IsReadable():
            continue

        base = region.GetRegionBase()
        size = region.GetRegionEnd() - base

        # Skip too small or too large regions
        if size > 0x3000000 or size < 0x1000:
            continue

        try:
            # Read memory
            to_read = min(size, 0x500000)  # Max 5MB
            content = process.ReadMemory(base, to_read, error)

            if error.Fail() or not content or len(content) == 0:
                continue

            # Search for key patterns
            for pattern_name, pattern in [("iphone", b"iphone\x00"), ("android", b"android\x00")]:
                pos = 0
                while True:
                    idx = content.find(pattern, pos)
                    if idx == -1:
                        break

                    # Check 0x70 bytes before for key
                    key_offset = idx - 0x70
                    if key_offset >= 0:
                        candidate = content[key_offset:key_offset + 32]
                        if len(candidate) == 32:
                            # Check if it's non-zero
                            if candidate != b"\x00" * 32:
                                hex_key = candidate.hex()
                                print(f"Found key candidate (pattern={pattern_name}, offset=0x{idx:x}): {hex_key}")
                                found_keys.append(hex_key)

                    pos = idx + 1

        except Exception as e:
            continue

    process.Detach()

    if found_keys:
        # Return first candidate
        return found_keys[0]

    return None

if __name__ == "__main__":
    print("Searching for WeChat encryption key...")
    key = extract_key()
    if key:
        print(f"\n=== KEY_FOUND: {key} ===")
        print(f"\nUse with: python wechat_decryptor.py --key {key} --db-dir <path> --output ./decrypted/")
    else:
        print("\n=== KEY_NOT_FOUND ===")
        print("The key could not be found. Possible reasons:")
        print("1. The key is stored in a memory region we couldn't access")
        print("2. The memory layout has changed in this WeChat version")
        print("3. WeChat stores the key differently on this system")
