# Read only stdin: the host and username are non-secret arguments.
BEGIN {
    host = ARGV[1]
    user = ARGV[2]
    ARGV[1] = ARGV[2] = ""
}
# postmap strips trailing ASCII whitespace from map values.
NR > 1 { exit 1 }
END {
    if (NR != 1 || !length($0) || (RT != "" && RT != "\n") || $0 ~ /[\r\x00]|[[:space:]]$/) exit 1
    printf "%s %s:%s\n", host, user, $0
}
