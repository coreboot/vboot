#!/bin/bash
#
# Copyright 2020 The ChromiumOS Authors
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.
#
# This script ensures absence of a <!-- tainted --> tag in image's license.

# Abort on error.
set -e

# Load common constants and variables.
. "$(dirname "$0")/common.sh"

usage() {
  echo "Usage ${PROG} image"
}

main() {
  if [[ $# -ne 1 ]]; then
    usage
    exit 1
  fi

  local image="$1"

  local loopdev rootfs
  if [[ -d "${image}" ]]; then
    rootfs="${image}"
  else
    rootfs=$(make_temp_dir)
    loopdev=$(loopback_partscan "${image}")
    mount_loop_image_partition_ro "${loopdev}" 3 "${rootfs}"
  fi

  local license
  local license_dir="${rootfs}/opt/google/chrome/resources"
  local tainted_tag="<!-- tainted -->"
  local file ret=0 checked="false"
  for license in "${license_dir}"/about_os_credits.html*; do
    if [[ ! -e "${license}" ]]; then
      continue
    fi
    case "${license}" in
      *.br)
        file="$(make_temp_file)"
        if ! brotli --decompress --stdout "${license}" >"${file}"; then
          ret=1
          continue
        fi
        ;;
      *.gz)
        file="$(make_temp_file)"
        if ! gunzip --stdout "${license}" >"${file}"; then
          ret=1
          continue
        fi
        ;;
      *.html)
        file="${license}"
        ;;
      *)
        ret=1
        warn "Unsupported extension: ${license}"
        ;;
    esac

    checked="true"
    if grep -q "${tainted_tag}" "${file}"; then
      echo "${license}:"
      echo "License file contains packages with LICENSE=TAINTED."
      echo "Remove those packages or modify their license to allow signing."
      # Print the list of tainted packages.
      sed -n '/Image is TAINTED/,/<\/ul>/{
        # Strip out HTML tags.
        s/<[^>]*>//g
        # Delete any empty lines.
        /^[[:space:]]*$/d
        p
      }' "${file}"
      ret=1
    else
      info "${license}: Clean!"
    fi
  done

  if [[ "${checked}" != "true" ]]; then
    warn "Unable to locate any license files to check"
  fi

  exit "${ret}"
}
main "$@"
