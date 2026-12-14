#!/bin/sh
# Classify the license of each module@version from its LICENSE file.
cd /tmp
while read m; do
  dir=$(go mod download -json "$m" 2>/dev/null | sed -n 's/.*"Dir": "\(.*\)",/\1/p')
  if [ -z "$dir" ]; then echo "$m,DOWNLOAD-FAILED,"; continue; fi
  f=$(ls "$dir" | grep -i -E '^(licen[cs]e|copying)' | head -1)
  if [ -z "$f" ]; then echo "$m,NO-LICENSE-FILE,"; continue; fi
  t=$(head -c 3000 "$dir/$f" | tr '\n' ' ')
  case "$t" in
    *"Apache License"*"Version 2.0"*) l=Apache-2.0;;
    *"Mozilla Public License"*"2.0"*) l=MPL-2.0;;
    *"GNU AFFERO"*) l=AGPL;;
    *"GNU LESSER"*) l=LGPL;;
    *"GNU GENERAL"*) l=GPL;;
    *"Permission is hereby granted, free of charge"*) l=MIT;;
    *"Permission to use, copy, modify, and/or distribute"*|*"Permission to use, copy, modify, and distribute"*) l=ISC;;
    *"Neither the name"*|*"names of its contributors"*|*"name of the copyright holder"*) l=BSD-3-Clause;;
    *"Redistribution and use in source and binary forms"*) l=BSD-2-Clause;;
    *"This is free and unencumbered"*) l=Unlicense;;
    *"CC0"*) l=CC0;;
    *) l=UNCLASSIFIED;;
  esac
  echo "$m,$l,$f"
done
