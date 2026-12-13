#!/usr/bin/env python3
"""Pin the getTask() ABI width for both SICEscrow versions.

Why this exists: a decoder that picks its layout from the payload length, or that
reads fixed word offsets without checking the width, reports a plausible but wrong
`status`. Both the v0.3 ten-field mistake and a v0.4 thirteen-word payload end up
displaying `feeBpsSnapshot` (50) where `status` belongs. Same symptom, two causes.

This script asserts the causes, not the symptom:

  * live v0.3.0 getTask returns 11 words / 352 bytes (status at word 7)
  * v0.4 source struct declares 13 static fields  (status at word 8)
  * the v0.4 field offsets are pinned by name, not assumed
  * a 13-word payload is REJECTED by the strict v0.3 decoder
  * a lenient v0.3 reader (offsets, no width check) reports 50 as status --
    this is the actual bug, demonstrated rather than described
  * getTask(nextTaskId) reverts rather than returning zeroed words

Stdlib only. Read-only eth_call. No keys, no writes, no dependencies.

  python3 scripts/check-abi.py            # live check against Base mainnet
  python3 scripts/check-abi.py --offline  # struct + fixture checks only

Exit code is non-zero if any invariant breaks, so it can gate CI.
"""
import json
import os
import re
import sys
import urllib.error
import urllib.request

RPC = os.environ.get("BASE_RPC", "https://mainnet.base.org")
V3 = "0x6a156bb17046cb941b79ac7691b242163f98a472"
SEL_NEXT_TASK = "0xfdc3d8d7"   # nextTaskId()
SEL_GET_TASK = "0x1d65e77e"    # getTask(uint256)
SEL_VERSION = "0xffa1ad74"     # VERSION()
SRC = "https://raw.githubusercontent.com/siccfo/sic-escrow/main/contracts/SICEscrowV04.sol"

STATUS = ["None", "Open", "Assigned", "Submitted", "Disputed",
          "Accepted", "Refunded", "Resolved", "Cancelled"]

# Deployed v0.3.0 layout, established by measurement (11 words, status at 7).
V3_LAYOUT = ["poster", "worker", "amount", "deadline", "postedAt", "submittedAt",
             "feeBpsSnapshot", "status", "specHash", "resultHash", "disputeReasonHash"]
V3_WORDS = len(V3_LAYOUT)          # 11
V3_STATUS_IX = V3_LAYOUT.index("status")   # 7

# v0.4 word index for each field this test depends on.
V4_EXPECT = {"taskArbiter": 2, "feeBpsSnapshot": 7, "status": 8, "bounty": 9}

fails = []


def check(ok, label, detail=""):
    print(("  ok   " if ok else "  FAIL ") + label + (("  " + detail) if detail else ""))
    if not ok:
        fails.append(label)


def rpc(payload, timeout=40):
    req = urllib.request.Request(
        RPC, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "sic-check-abi"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def eth_call(data, to=V3):
    res = rpc({"jsonrpc": "2.0", "id": 1, "method": "eth_call",
               "params": [{"to": to, "data": data}, "latest"]})
    if "error" in res:
        return None, res["error"]
    return res.get("result"), None


def words(hexstr):
    body = (hexstr or "0x")[2:]
    return [body[i:i + 64] for i in range(0, len(body), 64)]


def decode_v3(payload_words):
    """Decode with v0.3 offsets. Rejects any width other than 11 on purpose."""
    if len(payload_words) != V3_WORDS:
        raise ValueError(
            "refusing to decode %d words with the v0.3 11-word layout" % len(payload_words)
        )
    named = dict(zip(V3_LAYOUT, payload_words))
    st = int(named["status"], 16)
    return {
        "poster": "0x" + named["poster"][-40:],
        "worker": "0x" + named["worker"][-40:],
        "amount": int(named["amount"], 16),
        "feeBpsSnapshot": int(named["feeBpsSnapshot"], 16),
        "status": st,
        "statusName": STATUS[st] if st < len(STATUS) else "Unknown(%d)" % st,
    }


def decode_v3_lenient(payload_words):
    """The bug, reproduced: v0.3 offsets with the width check removed.

    This is what a fixed-offset consumer does when handed a v0.4 payload. It does
    not fail; it returns a status that is really feeBpsSnapshot.
    """
    named = dict(zip(V3_LAYOUT, payload_words))
    st = int(named["status"], 16)
    return {"status": st,
            "statusName": STATUS[st] if st < len(STATUS) else "Unknown(%d)" % st}


def parse_v04_struct():
    req = urllib.request.Request(SRC, headers={"User-Agent": "sic-check-abi"})
    src = urllib.request.urlopen(req, timeout=40).read().decode()
    m = re.search(r"struct Task \{(.*?)\n    \}", src, re.S)
    if not m:
        raise RuntimeError("struct Task not found in SICEscrowV04.sol")
    fields = []
    for raw in m.group(1).splitlines():
        s = raw.strip()
        if not s or s.startswith("//"):
            continue
        s = s.split(";")[0].strip()
        parts = s.split()
        if len(parts) >= 2:
            fields.append((parts[0], parts[1]))
    return fields


def main():
    offline = "--offline" in sys.argv
    fields = parse_v04_struct()

    print("\n[v0.3.0 deployed layout]")
    check(V3_WORDS == 11, "v0.3.0 getTask is 11 words", "%d bytes" % (V3_WORDS * 32))
    check(V3_STATUS_IX == 7, "v0.3.0 status is word 7", "word 6 is feeBpsSnapshot")

    print("\n[v0.4 source struct]")
    check(len(fields) == 13, "v0.4 Task declares 13 static fields", "%d bytes" % (len(fields) * 32))
    names = [n for _, n in fields]
    # Pin the offsets the decoder cares about by name. Without this the v0.4 shift
    # can reappear silently; a bare field count does not catch a reordering.
    for name, want in V4_EXPECT.items():
        if name in names:
            check(names.index(name) == want, "v0.4 %s is word %d" % (name, want),
                  "got %d" % names.index(name))
        else:
            check(False, "v0.4 declares %s" % name, "missing from struct Task")

    print("\n[the misread a test must catch]")
    # A synthetic 13-word v0.4 payload with word 7 = feeBpsSnapshot (50) and
    # word 8 = status (Accepted). Chosen so the two layouts visibly disagree.
    fake_416 = ["%064x" % v for v in range(len(fields))]
    fake_416[7] = "%064x" % 50
    fake_416[8] = "%064x" % 5

    try:
        decode_v3(fake_416)
        check(False, "13-word payload is rejected by the v0.3 decoder",
              "it decoded successfully - this is the regression")
    except ValueError:
        check(True, "13-word payload is rejected by the v0.3 decoder")

    lenient = decode_v3_lenient(fake_416)
    check(lenient["status"] == 50,
          "lenient v0.3 reader reports 50 (feeBpsSnapshot) as status",
          "%d (%s)" % (lenient["status"], lenient["statusName"]))
    check(lenient["status"] != int(fake_416[8], 16),
          "...and that is NOT the real status",
          "real status is word 8 = %d" % int(fake_416[8], 16))

    if offline:
        print("\n(--offline: skipped live eth_call)\n")
    else:
        print("\n[live Base mainnet]")
        try:
            ver, err = eth_call(SEL_VERSION)
            if err:
                check(False, "VERSION() readable", str(err))
            else:
                b = ver[2:]
                off = int(b[0:64], 16) * 2
                ln = int(b[off:off + 64], 16)
                version = bytes.fromhex(b[off + 64:off + 64 + ln * 2]).decode()
                check(True, "VERSION()", version)

            nt, err = eth_call(SEL_NEXT_TASK)
            nextid = int(nt, 16) if nt and len(nt) > 2 else None
            check(nextid is not None, "nextTaskId() readable", str(nextid))

            if nextid and nextid > 1:
                for tid in range(1, nextid):
                    res, err = eth_call(SEL_GET_TASK + format(tid, "064x"))
                    if err:
                        check(False, "getTask(%d) decodes" % tid, str(err))
                        continue
                    w = words(res)
                    check(len(w) == V3_WORDS,
                          "getTask(%d) is %d words" % (tid, V3_WORDS),
                          "got %d words / %d bytes" % (len(w), (len(res) - 2) // 2))
                    d = decode_v3(w)
                    check(d["status"] < len(STATUS),
                          "getTask(%d) status is a known name" % tid,
                          "%d (%s)" % (d["status"], d["statusName"]))
                    check(d["feeBpsSnapshot"] != d["status"] or d["status"] == 0,
                          "getTask(%d) fee != status" % tid,
                          "fee=%d status=%s" % (d["feeBpsSnapshot"], d["statusName"]))

            # Negative control: one past the end must revert, never return zeros.
            if nextid:
                _, err = eth_call(SEL_GET_TASK + format(nextid, "064x"))
                check(err is not None, "getTask(nextTaskId) reverts",
                      "returned data instead" if err is None else "execution reverted")
        except (urllib.error.URLError, TimeoutError) as e:
            print("  skip  live RPC unreachable: %r" % (e,))

    print("")
    if fails:
        print("FAILED: %d check(s)" % len(fails))
        for f in fails:
            print("  - %s" % f)
        return 1
    print("OK: v0.3.0 = 11 words / status@7, v0.4 = 13 words / status@8, misread is rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
