package controllers

import "testing"

func intPtr(v int) *int       { return &v }
func strPtr(v string) *string { return &v }

func TestBuildImgproxyURL_WidthAndFormat(t *testing.T) {
	ac := &AttachmentController{
		ImgproxyAddress: strPtr("http://imgproxy:8080"),
		S3DefaultBucket: "garage",
	}

	got := ac.buildImgproxyURL(
		strPtr("attachments/ff9b00c5-89c7-4306-a468-11ad3e24bd4d"),
		intPtr(720), nil, strPtr("webp"),
	)
	want := "http://imgproxy:8080/insecure/rs:fit:720:0:0/f:webp/plain/s3://garage/attachments/ff9b00c5-89c7-4306-a468-11ad3e24bd4d"
	if got != want {
		t.Fatalf("buildImgproxyURL() = %q, want %q", got, want)
	}
}

func TestBuildImgproxyURL_HeightAndFormat(t *testing.T) {
	ac := &AttachmentController{
		ImgproxyAddress: strPtr("http://imgproxy:8080"),
		S3DefaultBucket: "garage",
	}

	got := ac.buildImgproxyURL(strPtr("/attachments/pic.png"), nil, intPtr(360), strPtr("jpeg"))
	want := "http://imgproxy:8080/insecure/rs:fit:0:360:0/f:jpeg/plain/s3://garage/attachments/pic.png"
	if got != want {
		t.Fatalf("buildImgproxyURL() = %q, want %q", got, want)
	}
}

func TestBuildImgproxyURL_WidthAndHeight(t *testing.T) {
	ac := &AttachmentController{
		ImgproxyAddress: strPtr("http://imgproxy:8080"),
		S3DefaultBucket: "garage",
	}

	got := ac.buildImgproxyURL(strPtr("attachments/pic.png"), intPtr(720), intPtr(360), strPtr("png"))
	want := "http://imgproxy:8080/insecure/rs:fit:720:360:0/f:png/plain/s3://garage/attachments/pic.png"
	if got != want {
		t.Fatalf("buildImgproxyURL() = %q, want %q", got, want)
	}
}

func TestBuildImgproxyURL_DefaultsToWebP(t *testing.T) {
	ac := &AttachmentController{
		ImgproxyAddress: strPtr("http://imgproxy:8080"),
		S3DefaultBucket: "garage",
	}

	got := ac.buildImgproxyURL(strPtr("attachments/pic.png"), intPtr(720), nil, nil)
	want := "http://imgproxy:8080/insecure/rs:fit:720:0:0/f:webp/plain/s3://garage/attachments/pic.png"
	if got != want {
		t.Fatalf("buildImgproxyURL() = %q, want %q", got, want)
	}
}

func TestBuildImgproxyURL_NoOptions(t *testing.T) {
	ac := &AttachmentController{
		ImgproxyAddress: strPtr("http://imgproxy:8080"),
		S3DefaultBucket: "garage",
	}

	got := ac.buildImgproxyURL(strPtr("attachments/pic.png"), nil, nil, strPtr("webp"))
	want := "http://imgproxy:8080/insecure/f:webp/plain/s3://garage/attachments/pic.png"
	if got != want {
		t.Fatalf("buildImgproxyURL() = %q, want %q", got, want)
	}
}
