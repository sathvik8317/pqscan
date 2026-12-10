package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
)

func keys() {
	tlsKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	sessionKey, _ := ecdh.X25519().GenerateKey(rand.Reader)
	apiKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _, _ = tlsKey, sessionKey, apiKey
}
