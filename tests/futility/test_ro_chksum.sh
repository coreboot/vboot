#!/bin/bash -eux
# Copyright 2026 The ChromiumOS Authors
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

me=${0##*/}
TMP="$me.tmp"

# Work in scratch directory
cd "$OUTDIR"

DATADIR="${SCRIPT_DIR}/futility/data"
SHA256SUM="sha256sum"
SHA256_SIZE=32
DATA_SIZE=131040

set -o pipefail

infile_ec="${DATADIR}/helipilot_ec.bin"
tmpfile_ro="${TMP}.helipilot_ec_ro.bin"

outfile_chksum="${TMP}.ro_chksum.bin"
sha256sum_out="${TMP}.chksum.bin"
outfile_ec="${TMP}.helipilot_ec_chksum_signed.bin"

# Check that the required external variables exist
: "${OUTDIR:?Error: OUTDIR environment variable not set}"
: "${SCRIPT_DIR:?Error: SCRIPT_DIR environment variable not set}"
: "${FUTILITY:?Error: FUTILITY environment variable not set}"

if [[ ! -d "${OUTDIR}" ]]; then
    echo "Error: OUTDIR '${OUTDIR}' is not a directory." >&2
    exit 1
fi

if [[ ! -x "${FUTILITY}" ]]; then
    echo "Error: FUTILITY '${FUTILITY}' is not executable." >&2
    exit 1
fi

# ====================================================================
# Verify inputs
# ====================================================================
# Verify that input file exists
if [[ ! -e "${infile_ec}" ]]; then
    echo "Error: input file '${infile_ec}' is not found!" >&2
    exit 1
fi

# Verify that input file is not signed
if "${FUTILITY}" show --type ro_chksum "${infile_ec}"; then
    echo "Error: Input file '${infile_ec}' appears to be already signed." >&2
    exit 1
fi

# ====================================================================
# 1. Test Case #1 Create the checksum on RO section and verify output
# ====================================================================
# Create temporary RO file from input EC file
if ! "${FUTILITY}" dump_fmap -x "${infile_ec}" EC_RO:"${tmpfile_ro}"; then
    echo "Error: Can't dump EC_RO from '${infile_ec}' fmap." >&2
    exit 1
fi

# Verify that tmp RO file is not signed
if "${FUTILITY}" show --type ro_chksum "${tmpfile_ro}"; then
    echo "Error: Input file '${tmpfile_ro}' appears to be already signed." >&2
    exit 1
fi

# Create checksum for ec_ro (both default data_size and explicit --data_size)
"${FUTILITY}" sign --type ro_chksum "${tmpfile_ro}" "${outfile_chksum}"
if ! "${FUTILITY}" show --type ro_chksum --fv "${tmpfile_ro}" "${outfile_chksum}"; then
    echo "Error: Checksum mismatch in output file (default data_size)" >&2
    exit 1
fi

# Sign partial RO in place and verify
cp "${tmpfile_ro}" "${TMP}.ro_inplace.bin"
"${FUTILITY}" sign --type ro_chksum "${TMP}.ro_inplace.bin"
if ! "${FUTILITY}" show --type ro_chksum "${TMP}.ro_inplace.bin"; then
    echo "Error: In-place partial RO signing failed verification" >&2
    exit 1
fi

"${FUTILITY}" sign --type ro_chksum --data_size ${DATA_SIZE} \
                "${tmpfile_ro}" "${outfile_chksum}"

# Calculate checksum using linux shell commands, output to binary file
head -c ${DATA_SIZE} "${tmpfile_ro}" | "${SHA256SUM}" | cut -d ' ' -f 1 | xxd -r -p\
                > "${sha256sum_out}"

# Compare the two to ensure accuracy
if ! cmp "${outfile_chksum}" "${sha256sum_out}"; then
    echo "Error: Checksum mismatch between futility sign and shell calculation." >&2
    exit 1
fi

# Write the checksum to the tmp file
dd if="${outfile_chksum}" of="${tmpfile_ro}" bs=1 count=${SHA256_SIZE} \
                seek=${DATA_SIZE} conv=notrunc status=none;

# Verify that that temporary file is now correctly signed.
if ! "${FUTILITY}" show --type ro_chksum "${tmpfile_ro}"; then
    echo "Error: Checksum mismatch in output file" >&2
    exit 1
fi

if ! cmp "${TMP}.ro_inplace.bin" "${tmpfile_ro}"; then
    echo "Error: In-place partial RO image differs from OUTFILE + dd result." >&2
    exit 1
fi

# Also verify using the --fv option
if ! "${FUTILITY}" show --type ro_chksum --fv "${tmpfile_ro}" "${outfile_chksum}"; then
    echo "Error: Checksum mismatch in output file" >&2
    exit 1
fi

# ===========================================
# 2. Test Case #2 Sign the RO of an ec binary
# ===========================================
# Create signed EC binary
"${FUTILITY}" sign --type ro_chksum \
                "${infile_ec}" "${outfile_ec}"

# Verify that that output file is now correctly signed.
if ! "${FUTILITY}" show --type ro_chksum "${outfile_ec}"; then
    echo "Error: Checksum mismatch in output file" >&2
    exit 1
fi

# Verify that the RO_CHECKSUM FMAP area in the signed image matches the expected hash
if ! "${FUTILITY}" dump_fmap -x "${outfile_ec}" RO_CHECKSUM:"${outfile_chksum}"; then
    echo "Error: Can't dump RO_CHECKSUM from '${outfile_ec}' fmap." >&2
    exit 1
fi

if ! cmp "${outfile_chksum}" "${sha256sum_out}"; then
    echo "Error: Checksum in signed EC image does not match expected calculation." >&2
    exit 1
fi

# Verify that bytes outside RO_CHECKSUM in outfile_ec match infile_ec
"${FUTILITY}" load_fmap -o "${TMP}.expected_ec.bin" "${infile_ec}" \
                RO_CHECKSUM:"${sha256sum_out}"
if ! cmp "${outfile_ec}" "${TMP}.expected_ec.bin"; then
    echo "Error: Signed EC image modified bytes outside RO_CHECKSUM." >&2
    exit 1
fi

# ====================================================
# 3. Test Case #3 Sign the RO of an ec binary in place
# ====================================================
# Overwrite output file with input file for in place signing
cp "${infile_ec}" "${outfile_ec}"

# Verify that output file is not signed
if "${FUTILITY}" show --type ro_chksum "${outfile_ec}"; then
    echo "Error: Input file '${outfile_ec}' appears to be already signed." >&2
    exit 1
fi

# Sign output file in place
"${FUTILITY}" sign --type ro_chksum "${outfile_ec}"

# Verify that that output file is now correctly signed.
if ! "${FUTILITY}" show --type ro_chksum "${outfile_ec}" ; then
    echo "Error: Checksum mismatch in output file" >&2
    exit 1
fi

if ! cmp "${outfile_ec}" "${TMP}.expected_ec.bin"; then
    echo "Error: In-place signed EC image modified bytes outside RO_CHECKSUM." >&2
    exit 1
fi

# ====================================================================
# 4. Test Case #4 Negative cases (small --fv, tiny file, bad FMAP)
# ====================================================================
expect_err() {
    local pattern="$1"
    if ! grep -q -- "${pattern}" "${TMP}.err"; then
        echo "Error: Expected '${pattern}' in stderr, got:" >&2
        cat "${TMP}.err" >&2
        exit 1
    fi
}

# Reject --data_size (including 0) on a full FMAP image
for bad_size in ${DATA_SIZE} 0; do
    if "${FUTILITY}" sign --type ro_chksum --data_size "${bad_size}" \
                    "${infile_ec}" "${TMP}.bad_datasize_out.bin" 2>"${TMP}.err"; then
        echo "Error: Signing a full FMAP image with --data_size ${bad_size} succeeded." >&2
        exit 1
    fi
    expect_err "--data_size is not supported for full FMAP images"
done

# Reject --data_size 0 on a partial RO binary
if "${FUTILITY}" sign --type ro_chksum --data_size 0 \
                "${tmpfile_ro}" "${TMP}.bad_datasize_out.bin" 2>"${TMP}.err"; then
    echo "Error: Signing a partial RO binary with --data_size 0 succeeded." >&2
    exit 1
fi
expect_err "Invalid user specified data size"

# Reject an --fv file smaller than the checksum size, create 8 byte file for test
head -c 8 "${tmpfile_ro}" > "${TMP}.small_fv.bin"
if "${FUTILITY}" show --type ro_chksum --fv "${TMP}.small_fv.bin" \
                "${outfile_chksum}" 2>"${TMP}.err"; then
    echo "Error: Verification with a too small FV file succeeded." >&2
    exit 1
fi
expect_err "FV file is too small"

# Reject signing a partial RO file smaller than or equal to the checksum size
for tiny_file in "${TMP}.small_fv.bin" "${outfile_chksum}"; do
    if "${FUTILITY}" sign --type ro_chksum "${tiny_file}" \
                    "${TMP}.small_out.bin" 2>"${TMP}.err"; then
        echo "Error: Signing a too small file ('${tiny_file}') succeeded." >&2
        exit 1
    fi
    expect_err "File is too small"
done

# Extract the raw FMAP table to build malformed-FMAP negative test images.
# Each packed FmapAreaHeader entry stores two 4-byte little-endian uint32_t
# fields at the start of the 42-byte header (following the 56-byte FmapHeader):
#   area_offset: <header offset> + 0
#   area_size:   <header offset> + 4
if ! "${FUTILITY}" dump_fmap -x "${infile_ec}" FMAP:"${TMP}.fmap.bin"; then
    echo "Error: Can't dump FMAP from '${infile_ec}'." >&2
    exit 1
fi

# Locate the 0-based byte offset of each FmapAreaHeader inside the FMAP blob.
ro_chksum_hdr_off="$("${FUTILITY}" dump_fmap -p "${infile_ec}" | \
                awk '$1 == "RO_CHECKSUM" { print 56 + (NR - 1) * 42 }')"
ec_ro_hdr_off="$("${FUTILITY}" dump_fmap -p "${infile_ec}" | \
                awk '$1 == "EC_RO" { print 56 + (NR - 1) * 42 }')"

# Reject an image where RO_CHECKSUM overlaps EC_RO but is not at its end.
# Patch the area_offset fields (4-byte little-endian) so that:
#   - RO_CHECKSUM moves to [0, 32)       (area_offset = 0x00000000)
#   - EC_RO       moves to [16, 131088)  (area_offset = 0x00000010)
# This makes RO_CHECKSUM overlap the start of EC_RO from below (bytes 16..31),
# exercising the interval-overlap check in both sign and show.
cp "${TMP}.fmap.bin" "${TMP}.fmap_overlap.bin"
# Set RO_CHECKSUM.area_offset = 0
printf '\x00\x00\x00\x00' | dd of="${TMP}.fmap_overlap.bin" bs=1 count=4 \
                seek="${ro_chksum_hdr_off}" conv=notrunc status=none
# Set EC_RO.area_offset = 16 (0x10 little-endian)
printf '\x10\x00\x00\x00' | dd of="${TMP}.fmap_overlap.bin" bs=1 count=4 \
                seek="${ec_ro_hdr_off}" conv=notrunc status=none
"${FUTILITY}" load_fmap -o "${TMP}.bad_overlap.bin" "${infile_ec}" \
                FMAP:"${TMP}.fmap_overlap.bin"

if "${FUTILITY}" sign --type ro_chksum "${TMP}.bad_overlap.bin" \
                "${TMP}.bad_overlap_out.bin" 2>"${TMP}.err"; then
    echo "Error: Signing with invalid RO_CHECKSUM overlap succeeded." >&2
    exit 1
fi
expect_err "RO_CHECKSUM must be at the end of EC_RO"

if "${FUTILITY}" show --type ro_chksum "${TMP}.bad_overlap.bin" 2>"${TMP}.err"; then
    echo "Error: Show with invalid RO_CHECKSUM overlap succeeded." >&2
    exit 1
fi
expect_err "RO_CHECKSUM must be at the end of EC_RO"

# Also reject an interior overlap where RO_CHECKSUM is inside EC_RO ([0, 32)
# inside [0, 131072)), exercising the not-at-end clause (chksum >= data).
cp "${TMP}.fmap.bin" "${TMP}.fmap_interior_overlap.bin"
printf '\x00\x00\x00\x00' | dd of="${TMP}.fmap_interior_overlap.bin" bs=1 count=4 \
                seek="${ro_chksum_hdr_off}" conv=notrunc status=none
"${FUTILITY}" load_fmap -o "${TMP}.interior_overlap.bin" "${infile_ec}" \
                FMAP:"${TMP}.fmap_interior_overlap.bin"

if "${FUTILITY}" sign --type ro_chksum "${TMP}.interior_overlap.bin" \
                "${TMP}.interior_overlap_out.bin" 2>"${TMP}.err"; then
    echo "Error: Signing with interior RO_CHECKSUM overlap succeeded." >&2
    exit 1
fi
expect_err "RO_CHECKSUM must be at the end of EC_RO"

# Reject an image with an empty EC_RO area.
# Starting from the unmodified FMAP (RO_CHECKSUM at [131040, 131072)), patch
# EC_RO.area_size to 0 so EC_RO is [0, 0) (empty and non-overlapping).
cp "${TMP}.fmap.bin" "${TMP}.fmap_empty_ro.bin"
# Set EC_RO.area_size = 0
printf '\x00\x00\x00\x00' | dd of="${TMP}.fmap_empty_ro.bin" bs=1 count=4 \
                seek="$((ec_ro_hdr_off + 4))" conv=notrunc status=none
"${FUTILITY}" load_fmap -o "${TMP}.empty_ro.bin" "${infile_ec}" \
                FMAP:"${TMP}.fmap_empty_ro.bin"

if "${FUTILITY}" sign --type ro_chksum "${TMP}.empty_ro.bin" \
                "${TMP}.empty_ro_out.bin" 2>"${TMP}.err"; then
    echo "Error: Signing with empty EC_RO succeeded." >&2
    exit 1
fi
expect_err "EC_RO area in FMAP has no data to hash"

if "${FUTILITY}" show --type ro_chksum "${TMP}.empty_ro.bin" 2>"${TMP}.err"; then
    echo "Error: Show with empty EC_RO succeeded." >&2
    exit 1
fi
expect_err "EC_RO area in FMAP has no data to hash"

# Reject a truncated full FMAP image (len < fmap_size and len != EC_RO size)
head -c 524288 "${infile_ec}" > "${TMP}.trunc.bin"
cp "${TMP}.trunc.bin" "${TMP}.trunc_orig.bin"
if "${FUTILITY}" sign --type ro_chksum "${TMP}.trunc.bin" 2>"${TMP}.err"; then
    echo "Error: In-place signing of truncated FMAP image succeeded." >&2
    exit 1
fi
expect_err "Truncated FMAP image"
if ! cmp "${TMP}.trunc.bin" "${TMP}.trunc_orig.bin"; then
    echo "Error: Failed signing modified truncated FMAP image." >&2
    exit 1
fi
if "${FUTILITY}" sign --type ro_chksum "${TMP}.trunc.bin" \
                "${TMP}.trunc_out.bin" 2>"${TMP}.err"; then
    echo "Error: OUTFILE signing of truncated FMAP image succeeded." >&2
    exit 1
fi
expect_err "Truncated FMAP image"
if "${FUTILITY}" show --type ro_chksum "${TMP}.trunc.bin" 2>"${TMP}.err"; then
    echo "Error: Show on truncated FMAP image succeeded." >&2
    exit 1
fi
expect_err "Truncated FMAP image"

cleanup() {
    rm -rf "${TMP}"*
}
trap cleanup EXIT
exit 0
