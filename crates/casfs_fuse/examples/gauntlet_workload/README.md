# index-policy

Audit a staged Git index using its NUL-delimited native representation. Run
`git ls-files --stage -z | cargo run --locked --offline --quiet`. Each finding
reports the raw pathname in hexadecimal so tabs, newlines and non-UTF-8 bytes
remain distinguishable. Exit status 0 means clean, 1 means policy findings
and 2 means malformed input or policy.

The policy in `policy/default.conf` names the review profile, limits path
length in bytes and controls symlink admission. The scanner also reports
unmerged paths regardless of policy. Identical regular and executable blob
IDs are counted once; staged symlinks and gitlinks have separate counts.
