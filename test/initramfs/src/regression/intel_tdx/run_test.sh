#!/bin/sh

# SPDX-License-Identifier: MPL-2.0

set -e

./get_report/get_report

if [ -e /dev/tdx_guest ]; then
    # FIXME: Re-enable it once remote attestation works on the self-hosted runner.
    # ./gen_quote/gen_quote
    ./tsm_mr/tsm_mr.sh
fi
