# Computes what the glibc testsuite run has to build, from glibc's own
# dependency graph (see step.sh `probe`).
#
# Input (tab-separated):
#   D <target> <prerequisites>   explicit rule of a build-tree file
#   T <subdir> <test> <kinds>    official test program
#   M <subdir> <module>          test module (modules-names)
#
# Output (space-separated, build-tree paths):
#   O <object>                   object to compile
#   A <archive> <member>...      archive to create
#   S <module.so> <input>...     test module to link (shared)
#   P <program> <input>...       test program to link
#   R <program> <kinds>          test program to run (or not; by kind)
#
# Prerequisites that are glibc itself (libc, libm, libpthread, ld.so, crt
# files, ...) are dropped: purelibc-cc links purelibc in their place. A test
# program's link inputs are the remaining prerequisites in glibc's order, as
# `+link-tests` takes them from `$^`. A module the program links against is
# linked in as its objects: purelibc programs are static executables.

BEGIN { FS = "\t" }

$1 == "D" {
    pre[$2] = pre[$2] " " $3
    next
}

$1 == "T" {
    prog = b "/" $2 "/" $3
    progs[++nprogs] = prog
    progkinds[prog] = $4
    isprog[prog] = 1
    next
}

$1 == "M" {
    mods[++nmods] = b "/" $2 "/" $3 ".so"
    next
}

function glibc_part(p,    f) {
    f = p
    sub(/.*\//, "", f)
    if (p ~ "^" b "/(csu|linkobj)/") return 1
    if (p ~ "^" b "/elf/(ld\\.so|ld-linux[^/]*|librtld[^/]*|rtld[^/]*)$") return 1
    if (f ~ /^(libc|libm|libpthread|libdl|librt|libresolv|libcrypt|libutil|libanl|libnsl|libBrokenLocale|libmvec|libthread_db|libc_malloc_debug|libmemusage|libpcprofile|libSegFault|libnss_[A-Za-z0-9]+|libnss_test[0-9]*)\.so(\.[0-9.]+)?$/) return 1
    if (f ~ /^(libc|libm|libpthread|libdl|librt|libresolv|libcrypt|libutil|libanl|libnsl|libBrokenLocale|libmvec|libc_malloc_debug)(_nonshared|_pic)?\.a$/) return 1
    return 0
}

function kind(p) {
    if (p ~ /\.(o|os|oS|op)$/) return "obj"
    if (p ~ /\.so(\.[0-9]+)*$/) return "so"
    if (p ~ /\.a$/) return "ar"
    return ""
}

# Link-relevant prerequisites of target t, in order, without duplicates.
function inputs(t, dflt,    n, i, w, seen, out, k) {
    if (!(t in pre)) return dflt
    n = split(pre[t], w, /[ ]+/)
    out = ""
    for (i = 1; i <= n; i++) {
        # Only build-tree files; a rule using secondary expansion lists its
        # prerequisites unexpanded (`$$(objpfx)...`) in make's database.
        if (index(w[i], b "/") != 1) continue
        if ((w[i] in seen) || glibc_part(w[i])) continue
        seen[w[i]] = 1
        k = kind(w[i])
        if (k != "") out = out " " w[i]
    }
    return out
}

function need(p,    k, list, n, i, w, members) {
    if (p in needed) return
    needed[p] = 1
    k = kind(p)
    if (k == "obj") {
        print "O " p
    } else if (k == "ar") {
        list = ""
        n = split(pre[p], w, /[ ]+/)
        for (i = 1; i <= n; i++) {
            if (index(w[i], b "/") != 1 || kind(w[i]) != "obj") continue
            need(w[i])
            list = list " " w[i]
        }
        print "A " p list
    } else if (k == "so") {
        list = inputs(p, " " substr(p, 1, length(p) - 3) ".os")
        n = split(list, w, /[ ]+/)
        for (i = 1; i <= n; i++) if (w[i] != "") need(w[i])
        print "S " p list
    }
}

# A module's own objects and archives plus those of the modules it links,
# for linking it into a static program.
function flatten(p, seen,    list, n, i, w, out) {
    if (p in seen) return ""
    seen[p] = 1
    if (kind(p) != "so") return " " p
    list = inputs(p, " " substr(p, 1, length(p) - 3) ".os")
    n = split(list, w, /[ ]+/)
    out = ""
    for (i = 1; i <= n; i++) if (w[i] != "") out = out flatten(w[i], seen)
    return out
}

END {
    for (i = 1; i <= nmods; i++) need(mods[i])
    for (i = 1; i <= nprogs; i++) {
        prog = progs[i]
        list = inputs(prog, " " prog ".o " b "/support/libsupport_nonshared.a")
        n = split(list, w, /[ ]+/)
        line = ""
        delete seen
        for (j = 1; j <= n; j++) {
            if (w[j] == "") continue
            need(w[j])
            line = line flatten(w[j], seen)
        }
        print "P " prog line
        # What the run needs besides the program: modules it loads,
        # objects and archives its `.out` rule names.
        n = split(inputs(prog ".out", ""), w, /[ ]+/)
        for (j = 1; j <= n; j++) if (w[j] != "") need(w[j])
        print "R " prog " " progkinds[prog]
    }
}
