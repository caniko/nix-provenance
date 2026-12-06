# Read only stdin: the host and username are non-secret arguments.
BEGIN {
    host = ARGV[1]
    user = ARGV[2]
    ARGV[1] = ARGV[2] = ""
}
# postmap strips trailing ASCII whitespace from map values.
NR == 1 && length($0) && RT == "" && $0 !~ /[\r\x00]|[[:space:]]$/ {
    printf "%s %s:%s\n", host, user, $0
    valid = 1
}
END {
    if (!valid) exit 1
}
