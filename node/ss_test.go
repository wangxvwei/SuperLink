package node

import (
	"fmt"
	"testing"
)

func TestDecodeSSURL(t *testing.T) {
	type args struct {
		s string
	}
	tests := []struct {
		name    string
		args    args
		want    Ss
		wantErr bool
	}{
		{
			name: "ss",
			args: args{
				s: "ss://" + Base64Encode("aes-256-gcm:test-password") + "@127.0.0.1:34020?type=tcp#example",
			},
		}, {
			name: "ss2",
			args: args{
				s: "ss://" + Base64Encode("aes-256-cfb:test-password@192.0.2.1:31444"),
			},
		}, {
			name: "no ss schema",
			args: args{
				s: "noss://" + Base64Encode("aes-256-cfb:test-password@192.0.2.1:31444"),
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DecodeSSURL(tt.args.s)
			if (err != nil) != tt.wantErr {
				t.Errorf("DecodeSSURL() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			fmt.Println(got)
		})
	}
}
