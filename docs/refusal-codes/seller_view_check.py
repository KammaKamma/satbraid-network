# SPDX-License-Identifier: Apache-2.0

import re
def seller_ok(v):
    if set(v) - {"code", "note"}: return False
    if v.get("code") == "over_limit": return False
    s = " ".join(str(x) for x in v.values())
    return not re.search(r"0x|\d|limit|budget", s, re.I)
