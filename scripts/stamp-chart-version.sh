#!/usr/bin/env bash
# Copyright 2027 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
#
# stamp-chart-version.sh CHART_YAML VERSION — set a chart's version and appVersion (its default
# image tags) to VERSION. The release uses it on the chart embedded in the rivora CLI.
set -euo pipefail

file=${1:?usage: stamp-chart-version.sh CHART_YAML VERSION}
version=${2:?usage: stamp-chart-version.sh CHART_YAML VERSION}
sed -e "s/^version:.*/version: ${version}/" -e "s/^appVersion:.*/appVersion: \"${version}\"/" "$file" > "$file.tmp"
mv "$file.tmp" "$file"
grep -qx "version: ${version}" "$file"
grep -qx "appVersion: \"${version}\"" "$file"
