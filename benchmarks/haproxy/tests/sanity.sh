set -eu

haproxy=$1
fixtures=$2

version=$("$haproxy" -v)
printf '%s\n' "$version" | grep -E '^HAProxy version 3\.2\.0-e134140d282c([[:space:]]|$)'
build_info=$("$haproxy" -vv)
printf '%s\n' "$build_info" | grep -F 'Built with multi-threading support'
printf '%s\n' "$build_info" | grep -F 'Available polling systems :'
printf '%s\n' "$build_info" | grep -E '^[[:space:]]+epoll :'

"$haproxy" -c -f "$fixtures/valid.cfg"
if invalid_output=$("$haproxy" -c -f "$fixtures/invalid.cfg" 2>&1); then
    echo 'HAProxy accepted a reference to a missing backend' >&2
    exit 1
fi
printf '%s\n' "$invalid_output" | grep -F "unable to find required default_backend: 'missing_backend'"
