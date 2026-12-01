package sharedstore_test

import (
	"context"
	"log"
	"net/http"

	"github.com/happydave/burrow"
	"github.com/happydave/burrow/examples/sharedstore"
)

// One host runs the coordinator.
func ExampleCoordinator() {
	log.Fatal(http.ListenAndServe(":8080", &sharedstore.Coordinator{}))
}

// Every host that shares the source address keeps its history there.
func ExampleClient() {
	cfg, _, err := burrow.LoadConfig("client.ovpn")
	if err != nil {
		log.Fatal(err)
	}
	cfg.AdmissionStore = &sharedstore.Client{URL: "http://192.0.2.10:8080"}
	tn, err := burrow.Connect(context.Background(), cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer tn.Close()
}
