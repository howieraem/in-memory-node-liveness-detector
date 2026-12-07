#!/usr/bin/env bash

# Copyright The Kubernetes Authors.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

set -o errexit
set -o nounset
set -o pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BOILERPLATE="${ROOT_DIR}/hack/boilerplate.go.txt"

missing=0
dirs=()
for d in cmd pkg test; do
  if [[ -d "${ROOT_DIR}/${d}" ]]; then
    dirs+=("${ROOT_DIR}/${d}")
  fi
done
if [[ "${#dirs[@]}" -eq 0 ]]; then
  exit 0
fi

while IFS= read -r -d '' file; do
  if ! grep -q "Licensed under the Apache License, Version 2.0" "${file}"; then
    echo "Missing Apache-2.0 boilerplate header: ${file}" >&2
    missing=1
  fi
done < <(find "${dirs[@]}" -name '*.go' -print0)

if [[ "${missing}" -ne 0 ]]; then
  echo "Please add the license header from ${BOILERPLATE}." >&2
  exit 1
fi
