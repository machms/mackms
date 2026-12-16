package aliyun_oss

import (
	"net"
	"net/http"

	"github.com/machms/mackms/internal/core"
	"github.com/machms/mackms/protocols/internal/objectstore"

	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/credentials"
	"github.com/aliyun/alibabacloud-oss-go-sdk-v2/oss/signer"
)

func Start(w *core.Runtime, l net.Listener) error {
	g, err := gateway(w)
	if err != nil {
		return err
	}
	go g.Serve(l)
	return nil
}

func gateway(w *core.Runtime) (*objectstore.Gateway, error) {
	v := w.Config.Values
	auth := credentials.Credentials{AccessKeyID: v["ak"], AccessKeySecret: v["sk"], SecurityToken: v["token"]}
	return objectstore.New(w, v["bucket"]+"."+objectstore.Endpoint(w), "", func(out *http.Request, key string) error {
		product, region, bucket := "oss", v["region"], v["bucket"]
		ctx := signer.SigningContext{Request: out, Credentials: &auth, Region: &region, Product: &product, Bucket: &bucket, Key: &key}
		return (&signer.SignerV4{}).Sign(out.Context(), &ctx)
	})
}
