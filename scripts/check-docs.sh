#!/usr/bin/env bash
set -euo pipefail

# Reject forbidden Unicode em dash (U+2014) in Markdown documentation.
if grep -RIn --include='*.md' --include='*.mdx' $'\u2014' .; then
  echo "ERROR: Forbidden U+2014 character detected in Markdown documentation." >&2
  exit 1
fi

echo "OK: No forbidden U+2014 characters found in Markdown documentation."
