#!/bin/sh

values=$(echo "$@" | tr -d -- '[],')

echo ">> Convert $values to hex:"

printf "X'"
printf '%02X' $values
printf "'"
printf '\n'
