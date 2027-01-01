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

func TestVcekCertificateExtensions_StructVersion0(t *testing.T) {
	tcb := kds.TCBVersionV0{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, Spl4: 4, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 8}
	hwid := []byte{0: 1, 63: 64}
	cert := &x509.Certificate{Extensions: test.CustomExtensionsV0(tcb, hwid, "", "Milan-B0")}
	got, err := kds.VcekCertificateExtensions(cert)
	if err != nil {
		t.Fatalf("kds.VcekCertificateExtensions() failed: %v", err)
	}
	want := &kds.Extensions{
		StructVersion: 0,
		ProductName:   "Milan-B0",
		HWID:          hwid,
		TCBVersion:    tcb,
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("kds.VcekCertificateExtensions() mismatch (-want +got):\n%s", diff)
	}
}

func TestVcekCertificateExtensions_MissingSPL(t *testing.T) {
	tcs := []struct {
		name string
		oid  asn1.ObjectIdentifier
	}{
		{name: "bl_spl", oid: kds.OidBlSpl},
		{name: "tee_spl", oid: kds.OidTeeSpl},
		{name: "snp_spl", oid: kds.OidSnpSpl},
		{name: "spl4", oid: kds.OidSpl4},
		{name: "spl5", oid: kds.OidSpl5},
		{name: "spl6", oid: kds.OidSpl6},
		{name: "spl7", oid: kds.OidSpl7},
		{name: "ucode_spl", oid: kds.OidUcodeSpl},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			exts := test.CustomExtensionsV0(kds.TCBVersionV0{}, make([]byte, 64), "", "Milan-B0")
			cert := &x509.Certificate{Extensions: withoutOID(exts, tc.oid)}
			if got, err := kds.VcekCertificateExtensions(cert); err == nil {
				t.Errorf("kds.VcekCertificateExtensions(cert without %s) = %+v, nil, want error", tc.oid, got)
			}
		})
	}
}

func v1Extensions() []pkix.Extension {
	return test.CustomExtensionsV1(kds.TCBVersionV1{}, make([]byte, 8), "", "Turin-B0")
}

func asn1Marshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := asn1.Marshal(v)
	if err != nil {
		t.Fatalf("asn1.Marshal(%v) failed: %v", v, err)
	}
	return b
}

func TestVcekCertificateExtensions_StructVersion1(t *testing.T) {
	v1TCB := kds.TCBVersionV1{BlSpl: 1, TeeSpl: 2, SnpSpl: 3, FmcSpl: 4, Spl5: 5, Spl6: 6, Spl7: 7, UcodeSpl: 8}
	v1HWID := []byte{1, 2, 3, 4, 5, 6, 7, 8}

	tcs := []struct {
		name string
		exts []pkix.Extension
		want *kds.Extensions
	}{
		{
			name: "tagged_hwid",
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
			name: "untagged_hwid",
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
				t.Fatalf("kds.VcekCertificateExtensions(%s) failed: %v", tc.name, err)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("kds.VcekCertificateExtensions(%s) mismatch (-want +got):\n%s", tc.name, diff)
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

func TestVcekCertificateExtensions_StructVersion1Errors(t *testing.T) {
	tcs := []struct {
		name string
		exts []pkix.Extension
	}{
		{
			name: "struct_version_1_without_fmc_spl",
			exts: withoutOID(v1Extensions(), kds.OidFmcSpl),
		},
		{
			name: "struct_version_0_with_fmc_spl",
			exts: append(
				test.CustomExtensionsV0(kds.TCBVersionV0{}, make([]byte, 64), "", "Milan-B0"),
				pkix.Extension{Id: kds.OidFmcSpl, Value: asn1Marshal(t, 1)},
			),
		},
		{
			name: "struct_version_1_with_spl4",
			exts: append(v1Extensions(), pkix.Extension{Id: kds.OidSpl4, Value: asn1Marshal(t, 1)}),
		},
		{
			name: "struct_version_1_4_byte_hwid",
			exts: test.CustomExtensionsV1(kds.TCBVersionV1{}, make([]byte, 4), "", "Turin-B0"),
		},
		{
			name: "struct_version_1_64_byte_hwid",
			exts: append(withoutOID(v1Extensions(), kds.OidHwid), pkix.Extension{Id: kds.OidHwid, Value: make([]byte, 64)}),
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
				t.Errorf("kds.VcekCertificateExtensions(%s) = %+v, nil, want error", tc.name, got)
			}
		})
	}
}
