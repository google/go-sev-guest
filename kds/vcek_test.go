// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package kds_test

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-sev-guest/kds"
	test "github.com/google/go-sev-guest/testing"
)

// These tests are in package kds_test because package testing imports package kds.

// withoutOID returns exts without any extension matching id.
func withoutOID(exts []pkix.Extension, id asn1.ObjectIdentifier) []pkix.Extension {
	var out []pkix.Extension
	for _, ext := range exts {
		if !ext.Id.Equal(id) {
			out = append(out, ext)
		}
	}
	return out
}

// v0Extensions returns a new slice of VCEK extensions with struct version 0 and security patch levels 1 to 8.
func v0Extensions() []pkix.Extension {
	return test.CustomExtensionsV0(
		kds.TCBVersionV0{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, Spl4: 4, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 8},
		[]byte{0: 1, 63: 64}, "", "Milan-B0")
}

// v1Extensions returns a new slice of VCEK extensions with struct version 1 and security patch levels 1 to 8.
func v1Extensions(t *testing.T) []pkix.Extension {
	t.Helper()
	exts, err := test.CustomExtensionsV1(
		kds.TCBVersionV1{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, FmcSpl: 4, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 8},
		[]byte{1, 2, 3, 4, 5, 6, 7, 8}, "", "Turin-B0")
	if err != nil {
		t.Fatalf("test.CustomExtensionsV1() = %v, %v, want nil error", exts, err)
	}
	return exts
}

// asn1Marshal returns v encoded as ASN.1 DER.
func asn1Marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatalf("asn1.Marshal(%v) = %v, %v, want nil error", v, b, err)
	}
	return b
}

func TestVcekCertificateExtensions(t *testing.T) {
	tcs := []struct {
		name string
		exts []pkix.Extension
		want *kds.Extensions
	}{
		{
			name: "struct_version_0",
			exts: v0Extensions(),
			want: &kds.Extensions{
				StructVersion: 0,
				ProductName:   "Milan-B0",
				HWID:          []byte{0: 1, 63: 64},
				TCBVersion:    kds.TCBVersionV0{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, Spl4: 4, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 8},
			},
		},
		{
			name: "struct_version_1",
			exts: v1Extensions(t),
			want: &kds.Extensions{
				StructVersion: 1,
				ProductName:   "Turin-B0",
				HWID:          []byte{1, 2, 3, 4, 5, 6, 7, 8},
				TCBVersion:    kds.TCBVersionV1{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, FmcSpl: 4, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 8},
			},
		},
		{
			// The AMD KDS writes the HWID without an ASN.1 type tag.
			name: "struct_version_1_untagged_hwid",
			exts: append(withoutOID(v1Extensions(t), kds.OidHwid),
				pkix.Extension{Id: kds.OidHwid, Value: []byte{1, 2, 3, 4, 5, 6, 7, 8}}),
			want: &kds.Extensions{
				StructVersion: 1,
				ProductName:   "Turin-B0",
				HWID:          []byte{1, 2, 3, 4, 5, 6, 7, 8},
				TCBVersion:    kds.TCBVersionV1{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, FmcSpl: 4, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 8},
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{Extensions: tc.exts}
			got, err := kds.VcekCertificateExtensions(cert)
			if err != nil {
				t.Fatalf("kds.VcekCertificateExtensions() = %+v, %v, want nil error", got, err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("kds.VcekCertificateExtensions() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestVcekCertificateExtensionsErrors(t *testing.T) {
	tcs := []struct {
		name    string
		exts    []pkix.Extension
		wantErr string
	}{
		{
			name:    "struct_version_0_without_spl4",
			exts:    withoutOID(v0Extensions(), kds.OidSpl4),
			wantErr: "Spl4",
		},
		{
			name:    "struct_version_1_without_fmc_spl",
			exts:    withoutOID(v1Extensions(t), kds.OidFmcSpl),
			wantErr: "FmcSpl",
		},
		{
			name:    "struct_version_0_with_fmc_spl",
			exts:    append(v0Extensions(), pkix.Extension{Id: kds.OidFmcSpl, Value: asn1Marshal(t, 2)}),
			wantErr: "unexpected fmcSPL extension",
		},
		{
			name:    "struct_version_1_with_spl4",
			exts:    append(v1Extensions(t), pkix.Extension{Id: kds.OidSpl4, Value: asn1Marshal(t, 2)}),
			wantErr: "unexpected spl4 extension",
		},
		{
			name:    "struct_version_1_wrong_hwid_length",
			exts:    append(withoutOID(v1Extensions(t), kds.OidHwid), pkix.Extension{Id: kds.OidHwid, Value: asn1Marshal(t, []byte{1, 2, 3, 4})}),
			wantErr: "size is 4, expected 8",
		},
		{
			name:    "struct_version_1_without_hwid",
			exts:    withoutOID(v1Extensions(t), kds.OidHwid),
			wantErr: "missing HWID extension",
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{Extensions: tc.exts}
			got, err := kds.VcekCertificateExtensions(cert)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("kds.VcekCertificateExtensions() = %+v, %v, want error containing %q", got, err, tc.wantErr)
			}
		})
	}
}
