#!/usr/bin/env perl
# List the pipelines whose last or middle command may stop reading before the input ends.
#   pipe_scan.pl <file>...      one line each: <file>:<line>: <that command>
# Under `set -o pipefail` such a command makes the one before it fail on SIGPIPE, so a pipeline that
# found what it looked for can count as failed. Reported after a `|`:
#   head; grep with -q, -m, -l or -L; sed with a q or Q command; awk with exit outside END; cmp; dd;
#   read; a while loop or a group with break, return, exit or read in it
# A shell function that stops reading early is not recognised by its name.
use strict;
use warnings;

# One command of a pipeline: quoted strings whole, up to the next unquoted | ; & ) or line end.
my $stage = qr/(?:'[^']*'|"(?:\\.|[^"\\])*"|\\.|[^|;&)\n'"\\])*/s;

sub stops_early {
    my ($cmd, $rest) = @_;
    $cmd =~ s/^(?:[A-Za-z_]\w*=\S*\s+|(?:command|env|sudo|exec|busybox)\s+)*//;
    return 1 if $cmd =~ /^(?:head|cmp|dd|read)\b/;
    if ($cmd =~ /^[efz]?grep\b/) {
        (my $bare = $cmd) =~ s/'[^']*'|"(?:\\.|[^"\\])*"/ Q /gs;
        return $bare =~ /\s-(?:[A-Za-z]*[qmlL]|-quiet|-silent|-max-count|-files-with)/;
    }
    return $cmd =~ /(?:^|[;\{}\s'"0-9\$\/!])[qQ](?=[\s;}'"0-9]|$)/ if $cmd =~ /^sed\b/;
    if ($cmd =~ /^[gm]?awk\b/) {
        $cmd =~ s/\bEND\s*\{.*//s;
        return $cmd =~ /\bexit\b/;
    }
    return $1 =~ /\b(?:break|return|exit)\b/ if $rest =~ /^while\b(.*?)\bdone\b/s;
    return $1 =~ /\b(?:read|break|return|exit)\b/ if $rest =~ /^[\{(]\s(.*?)[;\s][})]/s;
    return 0;
}

for my $file (@ARGV) {
    open my $fh, '<', $file or die "pipe_scan: $file: $!\n";
    my $text = do { local $/; <$fh> };
    close $fh;
    $text =~ s/^[ \t]*#.*$//mg;    # whole-line comments; the line count stays
    while ($text =~ /(?<![|>\\])\|&?(?!\|)(?:\s|\\\n)*/g) {
        my $rest = substr $text, pos $text;
        my ($cmd) = $rest =~ /^($stage)/;
        next unless stops_early($cmd, $rest);
        my $line = 1 + (substr($text, 0, pos $text) =~ tr/\n//);
        $cmd =~ s/\s+/ /g;
        $cmd =~ s/ $//;
        print "$file:$line: $cmd\n";
    }
}
