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
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-sev-guest/kds"
	test "github.com/google/go-sev-guest/testing"
)

// This file uses package kds_test to avoid an import cycle because testing imports kds.

func withoutOID(exts []pkix.Extension, id asn1.ObjectIdentifier) []pkix.Extension {
	var out []pkix.Extension
	for _, ext := range exts {
		if !ext.Id.Equal(id) {
			out = append(out, ext)
		}
	}
	return out
}

func v0Extensions() []pkix.Extension {
	return test.CustomExtensionsV0(
		kds.TCBVersionV0{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, Spl4: 4, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 8},
		[]byte{0: 1, 63: 64}, "", "Milan-B0")
}

func v1Extensions() []pkix.Extension {
	return test.CustomExtensionsV1(
		kds.TCBVersionV1{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, FmcSpl: 4, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 8},
		[]byte{1, 2, 3, 4, 5, 6, 7, 8}, "", "Turin-B0")
}

func asn1Marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatalf("asn1.Marshal(%v) failed: %v", v, err)
	}
	return b
}

func TestVcekCertificateExtensions(t *testing.T) {
	v0TCB := kds.TCBVersionV0{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, Spl4: 4, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 8}
	v0HWID := []byte{0: 1, 63: 64}
	v1TCB := kds.TCBVersionV1{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, FmcSpl: 4, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 8}
	v1HWID := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	tcs := []struct {
		name string
		exts []pkix.Extension
		want *kds.Extensions
	}{
		{
			name: "struct_version_0",
			exts: test.CustomExtensionsV0(v0TCB, v0HWID, "", "Milan-B0"),
			want: &kds.Extensions{
				StructVersion: 0,
				ProductName:   "Milan-B0",
				HWID:          v0HWID,
				TCBVersion:    v0TCB,
			},
		},
		{
			name: "struct_version_1",
			exts: test.CustomExtensionsV1(v1TCB, v1HWID, "", "Turin-B0"),
			want: &kds.Extensions{
				StructVersion: 1,
				ProductName:   "Turin-B0",
				HWID:          v1HWID,
				TCBVersion:    v1TCB,
			},
		},
		{
			// AMD KDS sends HWID bytes without an ASN.1 type tag.
			name: "struct_version_1_untagged_hwid",
			exts: append(
				withoutOID(test.CustomExtensionsV1(v1TCB, v1HWID, "", "Turin-B0"), kds.OidHwid),
				pkix.Extension{Id: kds.OidHwid, Value: v1HWID},
			),
			want: &kds.Extensions{
				StructVersion: 1,
				ProductName:   "Turin-B0",
				HWID:          v1HWID,
				TCBVersion:    v1TCB,
			},
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{Extensions: tc.exts}
			got, err := kds.VcekCertificateExtensions(cert)
			if err != nil {
				t.Fatalf("kds.VcekCertificateExtensions() failed: %v", err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("kds.VcekCertificateExtensions() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestVlekCertificateExtensions_StructVersion1(t *testing.T) {
	tcb := kds.TCBVersionV1{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, FmcSpl: 4, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 8}
	exts := test.CustomExtensionsV1(tcb, nil, "test-csp", "Turin")
	got, err := kds.VlekCertificateExtensions(&x509.Certificate{Extensions: exts})
	if err != nil {
		t.Fatalf("kds.VlekCertificateExtensions() failed: %v", err)
	}
	want := &kds.Extensions{
		StructVersion: 1,
		ProductName:   "Turin",
		TCBVersion:    tcb,
		CspID:         "test-csp",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("kds.VlekCertificateExtensions() mismatch (-want +got):\n%s", diff)
	}
}

func TestVcekCertificateExtensions_Errors(t *testing.T) {
	tcs := []struct {
		name string
		exts []pkix.Extension
	}{
		{
			name: "struct_version_0_without_spl4",
			exts: withoutOID(v0Extensions(), kds.OidSpl4),
		},
		{
			name: "struct_version_1_without_fmc_spl",
			exts: withoutOID(v1Extensions(), kds.OidFmcSpl),
		},
		{
			name: "struct_version_0_with_fmc_spl",
			exts: append(v0Extensions(), pkix.Extension{Id: kds.OidFmcSpl, Value: asn1Marshal(t, 2)}),
		},
		{
			name: "struct_version_1_with_spl4",
			exts: append(v1Extensions(), pkix.Extension{Id: kds.OidSpl4, Value: asn1Marshal(t, 2)}),
		},
		{
			name: "struct_version_1_4_byte_hwid",
			exts: append(withoutOID(v1Extensions(), kds.OidHwid), pkix.Extension{Id: kds.OidHwid, Value: asn1Marshal(t, []byte{1, 2, 3, 4})}),
		},
		{
			name: "struct_version_1_64_byte_hwid",
			exts: append(withoutOID(v1Extensions(), kds.OidHwid), pkix.Extension{Id: kds.OidHwid, Value: []byte{0: 1, 63: 64}}),
		},
		{
			name: "struct_version_1_without_hwid",
			exts: withoutOID(v1Extensions(), kds.OidHwid),
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			cert := &x509.Certificate{Extensions: tc.exts}
			if got, err := kds.VcekCertificateExtensions(cert); err == nil {
				t.Errorf("kds.VcekCertificateExtensions() = %+v, nil, want error", got)
			}
		})
	}
}
