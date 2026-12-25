#!/bin/bash
# Every server form with both clients. The large file has 1 GiB for the
# distribution's programs and 128 MiB for the others.
cd "$(dirname "$0")" || exit 1
for form in agent next sshd; do
  BIG=1024 nice timeout 1500 ./run.sh $form system > output/$form-system.txt 2>&1
  BIG=128 nice timeout 900 ./run.sh $form newest > output/$form-newest.txt 2>&1
done
tail -qn1 output/*.txt
