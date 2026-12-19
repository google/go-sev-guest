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
