package expr

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

func TestObjref(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		objref Objref
		// want is NFTA_EXPR_DATA as nft(8) encodes it.
		want []byte
	}{
		{
			// counter name "fwded"
			name:   "immediate",
			objref: Objref{Type: 1, Name: "fwded"},
			want:   []byte("\x08\x00\x01\x00\x00\x00\x00\x01\x09\x00\x02\x00\x66\x77\x64\x65\x64\x00\x00\x00"),
		},
		{
			// limit name ip daddr map @test-objmap
			name:   "object map",
			objref: Objref{SetSrcReg: 1, SetName: "test-objmap", SetID: 1},
			want:   []byte("\x08\x00\x03\x00\x00\x00\x00\x01\x0f\x00\x04\x00\x74\x65\x73\x74\x2d\x6f\x62\x6a\x6d\x61\x70\x00\x08\x00\x05\x00\x00\x00\x00\x01"),
		},
		{
			// as the kernel dumps it: without NFTA_OBJREF_SET_ID
			name:   "object map without set ID",
			objref: Objref{SetSrcReg: 1, SetName: "test-objmap"},
			want:   []byte("\x08\x00\x03\x00\x00\x00\x00\x01\x0f\x00\x04\x00\x74\x65\x73\x74\x2d\x6f\x62\x6a\x6d\x61\x70\x00"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := tt.objref.marshal(0 /* don't care in this test */)
			if err != nil {
				t.Fatalf("marshal error: %+v", err)
			}
			ad, err := netlink.NewAttributeDecoder(data)
			if err != nil {
				t.Fatalf("NewAttributeDecoder() error: %+v", err)
			}
			ad.ByteOrder = binary.BigEndian
			var nobjref Objref
			for ad.Next() {
				if ad.Type() == unix.NFTA_EXPR_DATA {
					if got := ad.Bytes(); !bytes.Equal(got, tt.want) {
						t.Errorf("NFTA_EXPR_DATA = %x, want %x", got, tt.want)
					}
					if err := nobjref.unmarshal(0, ad.Bytes()); err != nil {
						t.Fatalf("unmarshal error: %+v", err)
					}
				}
			}
			if !reflect.DeepEqual(tt.objref, nobjref) {
				t.Fatalf("original %+v and recovered %+v Objref structs are different", tt.objref, nobjref)
			}
		})
	}
}
