package kms

import (
	"bytes"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
)

func v4Info(t *testing.T) *PublicKeyInfo {
	t.Helper()
	k, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	return &PublicKeyInfo{Kind: AWS, Resource: "arn:aws:kms:us-east-1:1:key/m", Alg: MLKEM768, KEMKey: k.EncapsulationKey()}
}

func v2Info(t *testing.T) *PublicKeyInfo {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return &PublicKeyInfo{Kind: GCP, Resource: "projects/p/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1", Alg: RSAOAEPSHA256_2048, PubKey: &priv.PublicKey}
}

func TestV4DescriptorRoundTrip(t *testing.T) {
	info := v4Info(t)
	info.Previous = v2Info(t)
	body, err := EncodeDescriptor(info)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"version": 4`) || !strings.Contains(string(body), `"previous": {`) {
		t.Fatalf("descriptor = %s", body)
	}
	got, err := ParseDescriptor(body)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version() != 4 || got.Kind != AWS || got.Resource != info.Resource || !bytes.Equal(got.KEMKey.Bytes(), info.KEMKey.Bytes()) {
		t.Errorf("v4 part changed: %+v", got)
	}
	p := got.Previous
	if p == nil || p.Version() != 2 || p.Kind != GCP || p.Resource != info.Previous.Resource || p.PubKey.N.Cmp(info.Previous.PubKey.N) != 0 {
		t.Errorf("previous changed: %+v", p)
	}

	// Without a previous key there is no "previous" field at all.
	info.Previous = nil
	body, _ = EncodeDescriptor(info)
	if strings.Contains(string(body), "previous") {
		t.Errorf("descriptor without a previous key = %s", body)
	}
}

func TestV4DescriptorRejections(t *testing.T) {
	good := v4Info(t)
	goodBody, _ := EncodeDescriptor(good)
	v2Body, _ := EncodeDescriptor(v2Info(t))
	nested := v4Info(t)
	nestedBody, _ := EncodeDescriptor(nested)

	for name, body := range map[string]string{
		"wrong algorithm":       strings.Replace(string(goodBody), `"ML-KEM-768"`, `"ML-KEM-1024"`, 1),
		"short key":             `{"version":4,"provider":"aws","resource":"r","algorithm":"ML-KEM-768","public_key":"AAAA"}`,
		"no resource":           `{"version":4,"provider":"aws","resource":"","algorithm":"ML-KEM-768","public_key":"AAAA"}`,
		"unknown provider":      strings.Replace(string(goodBody), `"aws"`, `"oracle"`, 1),
		"v4 as previous":        strings.Replace(string(goodBody), "\n}", `,"previous":`+string(nestedBody)+"}", 1),
		"previous on a v2":      strings.Replace(string(v2Body), "\n}", `,"previous":`+string(v2Body)+"}", 1),
		"v3 as previous":        strings.Replace(string(goodBody), "\n}", `,"previous":{"version":3}}`, 1),
		"unsupported version 5": `{"version":5}`,
	} {
		if _, err := ParseDescriptor([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	bad := v4Info(t)
	bad.Previous = v4Info(t)
	if _, err := EncodeDescriptor(bad); err == nil {
		t.Error("EncodeDescriptor kept a v4 key as previous")
	}
	v2 := v2Info(t)
	v2.Previous = v2Info(t)
	if _, err := EncodeDescriptor(v2); err == nil {
		t.Error("EncodeDescriptor gave a v2 key a previous key")
	}
}
