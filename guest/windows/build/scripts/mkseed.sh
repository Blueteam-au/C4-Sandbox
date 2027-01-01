#!/bin/bash
set -e
for pair in "server c4winsrv" "win11 c4win11"; do
  set -- $pair; name=$1; machine=$2
  d=$(mktemp -d)
  cat > $d/c4.json <<JSON
{"controller":"192.168.119.1","result_port":2042,"machine":"$machine","address":"192.168.119.2","prefix":30,"web":null,"license":{}}
JSON
  genisoimage -quiet -output $HOME/iso/test-seed-$name.iso -volid C4SEED -joliet -rock $d/c4.json
  rm -rf $d
done
