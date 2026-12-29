# tmp/size-* only (size-trim analysis). Adds a linker map and -fstack-usage, and after the
# link prints symbol sizes, per-object sizes from the map and stack frames into the build log.
# Never merge this file.
import os, re, subprocess, glob
Import("env")

build_dir = env.subst("$BUILD_DIR")
map_path = os.path.join(build_dir, "firmware.map")
env.Append(LINKFLAGS=["-Wl,-Map," + map_path])
env.Append(CCFLAGS=["-fstack-usage"])


def tool(name):
    cc = env.subst("$CC")
    base = os.path.basename(cc)
    d = os.path.dirname(cc)
    cand = re.sub(r"gcc$", name, base)
    if d:
        return os.path.join(d, cand)
    return cand


def parse_map(path):
    # GNU ld map: input section lines ' .sect  0xADDR  0xSIZE  file' (may wrap after a long name).
    per = {}
    out_sec = None
    pending = None
    rx_out = re.compile(r"^(\.\S+)\s+0x[0-9a-f]+\s+0x[0-9a-f]+")
    rx_in = re.compile(r"^ (\S+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S.*)$")
    rx_name = re.compile(r"^ (\S+)$")
    rx_cont = re.compile(r"^\s+0x([0-9a-f]+)\s+0x([0-9a-f]+)\s+(\S.*)$")
    started = False
    with open(path, errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            if not started:
                if line.startswith("Linker script and memory map"):
                    started = True
                continue
            m = rx_out.match(line)
            if m:
                out_sec = m.group(1)
                pending = None
                continue
            m = rx_in.match(line)
            if m:
                addr = int(m.group(2), 16); size = int(m.group(3), 16); obj = m.group(4)
                if size and addr:
                    k = (out_sec, obj); per[k] = per.get(k, 0) + size
                pending = None
                continue
            m = rx_name.match(line)
            if m:
                pending = m.group(1)
                continue
            if pending:
                m = rx_cont.match(line)
                if m:
                    addr = int(m.group(1), 16); size = int(m.group(2), 16); obj = m.group(3)
                    if size and addr:
                        k = (out_sec, obj); per[k] = per.get(k, 0) + size
                pending = None
    return per


def dump(source, target, env):
    elf = str(target[0])
    print("=====SIZEDUMP-BEGIN=====")
    try:
        print("=====SIZE-A=====")
        print(subprocess.run([tool("size"), "-A", elf], capture_output=True, text=True).stdout)
        print("=====NM=====")
        r = subprocess.run([tool("nm"), "-S", "-C", "--size-sort", elf], capture_output=True, text=True)
        print(r.stdout)
        if r.stderr:
            print("nm stderr:", r.stderr[:500])
        print("=====MAP-OBJ=====")
        if os.path.exists(map_path):
            per = parse_map(map_path)
            for (sec, obj), sz in sorted(per.items(), key=lambda kv: -kv[1]):
                o = obj.replace(build_dir + "/", "")
                print("%8d %s %s" % (sz, sec, o))
        else:
            print("no map")
        print("=====SU=====")
        for su in glob.glob(os.path.join(build_dir, "**", "*.su"), recursive=True):
            rel = su.replace(build_dir + "/", "")
            if not (rel.startswith("src") or "simple_repeater" in rel or "helpers" in rel):
                continue
            with open(su, errors="replace") as f:
                for line in f:
                    print(rel + "\t" + line.rstrip())
    except Exception as e:
        print("sizedump error", e)
    print("=====SIZEDUMP-END=====")


env.AddPostAction("$BUILD_DIR/${PROGNAME}.elf", dump)
