#!/usr/bin/env bash
# Read migration versions from the ordered Go slice without building a package.

migrations_json() { # <source tree>
  local go=$1/backend/internal/database
  local ids base
  base=$(sed -n 's/^const BaselineVersion = "\([^"]*\)"$/\1/p' "$go"/*.go) || die "cannot read BaselineVersion"
  ids=$(LC_ALL=C awk -v base="$base" '
    function fail(msg) {
      print FILENAME ":" NR ": " msg > "/dev/stderr"
      failed = 1
      exit 1
    }

    # Only accept a single literal or the baseline constant as the whole field.
    function finish_field(    id) {
      if (value == "") fail("missing migration field value")
      if (key == "Version") {
        if (version != "") fail("duplicate Version field")
        if (value == "BaselineVersion") {
          if (base == "" || base ~ /\n/) fail("BaselineVersion not found or ambiguous")
          id = base
        } else if (value ~ /^"[^"\\]+"$/) {
          id = substr(value, 2, length(value)-2)
        } else fail("migration version is neither a literal nor BaselineVersion")
        if (seen[id]++) fail("duplicate migration Version: " id)
        version = id
      }
      key = value = ""
    }

    # Ignore delimiters inside function bodies, calls and composite literals.
    # At entry level only a comma or the closing brace can finish a field.
    function token(t) {
      if (!state) return
      if (state == "done") fail("unexpected text after migrations slice")
      if (state == "entry") {
        if (t == "}") { state = "done"; return }
        if (t != "{") fail("unrecognized migration entry: " t)
        version = ""
        state = "field"
      } else if (state == "comma") {
        if (t != ",") fail("missing comma after migration entry")
        state = "entry"
      } else if (depth) {
        if (t in closer) stack[++depth] = closer[t]
        else if (t == "}" || t == ")" || t == "]") {
          if (t != stack[depth]) fail("mismatched delimiter")
          depth--
        }
      } else if (t == "}") {
        if (state == "value") finish_field()
        if (key != "" || version == "") fail("migration entry has no single Version")
        print version
        state = "comma"
      } else if (state == "field") {
        if (t !~ /^[A-Za-z_][A-Za-z_0-9]*$/) fail("unrecognized migration field")
        key = t
        state = "colon"
      } else if (state == "colon") {
        if (t != ":") fail("expected colon after " key)
        state = "value"
      } else if (t == ",") {
        finish_field()
        state = "field"
      } else {
        if (t == ":" || t == "]" || t == ")") fail("unexpected migration delimiter")
        if (t in closer) stack[++depth] = closer[t]
        value = value (value == "" ? "" : " ") t
      }
    }

    BEGIN { closer["{"] = "}"; closer["("] = ")"; closer["["] = "]" }
    !state && !until && sub(/^var migrations = \[\]Migration\{/, "") { state = "entry" }
    {
      # Keep multi-line comments and raw strings opaque even across lines.
      while (length($0)) {
        if (until) {
          pos = index($0, until)
          if (!pos) next
          $0 = substr($0, pos + length(until))
          until = ""
        } else if (sub(/^[[:space:]]+/, "")) continue
        else if (/^\/\//) break
        else if (sub(/^\/\*/, "")) until = "*/"
        else if (sub(/^`/, "")) { token("`"); until = "`" }
        else {
          if (match($0, /^("[^"\\]*(\\.[^"\\]*)*"|\047[^\047\\]*(\\.[^\047\\]*)*\047|[[:alnum:]_]+)/)) {
            t = substr($0, 1, RLENGTH)
          } else {
            if (/^["\047]/) fail("unfinished quoted literal")
            t = substr($0, 1, 1)
          }
          token(t)
          $0 = substr($0, length(t)+1)
        }
      }
      if (state == "done" && !until) exit
    }
    END {
      if (!failed && (state != "done" || until)) fail("migrations slice not found or unfinished")
    }
  ' "$go/migrations.go") || die "cannot read migrations from $go/migrations.go"
  [ -n "$ids" ] || die "no migrations found in $go/migrations.go"
  jq -Rn '[inputs]' <<<"$ids"
}
