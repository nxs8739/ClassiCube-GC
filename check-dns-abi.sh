#!/usr/bin/env bash
set -euo pipefail
export DEVKITPRO="${DEVKITPRO:-/opt/devkitpro}"
lib="$DEVKITPRO/libogc2/gamecube/lib/libbba.a"
[[ -f "$lib" ]] || { echo "Missing $lib" >&2; exit 1; }
# Fail closed if the installed private DHCP ABI differs from the examined build.
readelf --debug-dump=info "$lib" | python3 -c 'import re,sys
# Parse DWARF structure/member records, not arbitrary byte offsets from a guess.
structs={}; current=None; member=None; depth=0; tag=None; name=None; loc=None; size=None

def flush():
    global current,member,name,loc,size
    if tag=='"'"'DW_TAG_structure_type'"'"':
        current=None
        if name in ('"'"'netif'"'"','"'"'dhcp'"'"') and size is not None:
            current=(name,size,{})
            structs.setdefault(name,[]).append(current)
    elif tag=='"'"'DW_TAG_member'"'"' and current and depth==current_depth+1 and name and loc is not None:
        current[2][name]=loc
    elif tag and depth<=current_depth:
        current=None
current_depth=-1
for line in sys.stdin:
    m=re.match(r'"'"'\s*<(\d+)><[0-9a-f]+>: Abbrev Number: \d+(?: \((DW_TAG_\w+)\))?'"'"',line)
    if m:
        flush()
        depth=int(m[1]); tag=m[2]; name=None; loc=None; size=None
        if tag=='"'"'DW_TAG_structure_type'"'"': current_depth=depth
        continue
    m=re.search(r'"'"'DW_AT_name\s*:\s*(.*)'"'"',line)
    if m: name=m[1].rsplit('"'"': '"'"',1)[-1].strip()
    m=re.search(r'"'"'DW_AT_(data_member_location|byte_size)\s*:\s*(\d+)\s*$'"'"',line)
    if m:
        if m[1]=='"'"'byte_size'"'"': size=int(m[2])
        else: loc=int(m[2])
flush()
expected={'"'"'netif'"'"':(52,{'"'"'dhcp'"'"':32}),'"'"'dhcp'"'"':(88,{'"'"'dns_count'"'"':64,'"'"'offered_dns_addr'"'"':68})}
for name,(sz,fields) in expected.items():
    entries=[x for x in structs.get(name,[]) if all(k in x[2] for k in fields)]
    if not entries or any(x[1]!=sz or any(x[2][k]!=v for k,v in fields.items()) for x in entries):
        raise SystemExit('"'"'Unsupported or missing libbba DWARF layout for '"'"'+name+'"'"'; no source changes made.'"'"')
    print('"'"'ABI verified:'"'"',name,sz,fields, '"'"'matching definitions:'"'"',len(entries))
'
