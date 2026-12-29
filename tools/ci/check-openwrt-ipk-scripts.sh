#!/bin/sh
set -eu

package=${1:?"usage: $0 PACKAGE.ipk [EXPECTED_ARCHITECTURE]"}
expected_architecture=${2:-}
tmp_dir=$(mktemp -d)
trap 'rm -rf "$tmp_dir"' EXIT HUP INT TERM

if ar t "$package" > "$tmp_dir/members" 2>/dev/null; then
    container=ar
else
    container=tar
    tar -tf "$package" > "$tmp_dir/members"
fi

extract_archive() {
    if ! member=$(
        awk -v kind="$1" '
            { sub(/\r$/, "") }
            $0 ~ "^([.]/)?" kind "[.]tar([.][a-z0-9]+)?$" { member=$0; count++ }
            END { if (count != 1) exit 1; print member }
        ' "$tmp_dir/members"
    ); then
        echo "$package must contain exactly one $1.tar archive" >&2
        exit 1
    fi
    if [ "$container" = ar ]; then
        ar p "$package" "$member"
    else
        tar -xOf "$package" "$member"
    fi
}

control_archive="$tmp_dir/control.tar"
extract_archive control > "$control_archive"
tar -tf "$control_archive" > "$tmp_dir/control-files"

if [ -n "$expected_architecture" ]; then
    if ! control_member=$(
        awk '
            $0 == "control" || $0 == "./control" { member=$0; count++ }
            END { if (count != 1) exit 1; print member }
        ' "$tmp_dir/control-files"
    ); then
        echo "$package must contain exactly one control file" >&2
        exit 1
    fi
    tar -xOf "$control_archive" "$control_member" > "$tmp_dir/control"
    if ! architecture=$(
        awk '
            /^Architecture:/ {
                value=$0
                sub(/^Architecture:[ \t]*/, "", value)
                sub(/[ \t\r]*$/, "", value)
                count++
            }
            END { if (count != 1 || value == "") exit 1; print value }
        ' "$tmp_dir/control"
    ); then
        echo "$package control must contain exactly one nonempty Architecture field" >&2
        exit 1
    fi
    if [ "$architecture" != "$expected_architecture" ]; then
        echo "$package Architecture is '$architecture', expected '$expected_architecture'" >&2
        exit 1
    fi
fi

if awk '$0 ~ /(^|\/)postinst-pkg$/ { found=1 } END { exit !found }' \
    "$tmp_dir/control-files"; then
    echo "$package contains postinst-pkg; OpenWrt default_postinst would recursively execute it" >&2
    exit 1
fi

postinst_member=$(
    awk '$0 ~ /(^|\/)postinst$/ { print; exit }' "$tmp_dir/control-files"
)
if [ -z "$postinst_member" ]; then
    echo "No postinst script in $package" >&2
    exit 1
fi

tar -xOf "$control_archive" "$postinst_member" > "$tmp_dir/postinst"
default_postinst_calls=$(
    awk '
        /^[[:space:]]*default_postinst([[:space:]]|$)/ { calls++ }
        END { print calls + 0 }
    ' "$tmp_dir/postinst"
)
if [ "$default_postinst_calls" -ne 1 ]; then
    echo "$package postinst must invoke default_postinst exactly once; found $default_postinst_calls" >&2
    exit 1
fi

extract_archive data > "$tmp_dir/data.tar"
keep=lib/upgrade/keep.d/magitrickle
tar -tf "$tmp_dir/data.tar" > "$tmp_dir/data-files"
if ! keep_member=$(
    awk -v keep="$keep" '
        $0 == keep || $0 == "./" keep { member=$0; count++ }
        END { if (count != 1) exit 1; print member }
    ' "$tmp_dir/data-files"
); then
    echo "$package must contain exactly one /$keep" >&2
    exit 1
fi
tar -xOf "$tmp_dir/data.tar" "$keep_member" > "$tmp_dir/keep"
if ! cmp -s "$tmp_dir/keep" "$(dirname "$0")/../../files/openwrt/$keep"; then
    echo "$package has an incorrect sysupgrade rule in /$keep" >&2
    exit 1
fi
