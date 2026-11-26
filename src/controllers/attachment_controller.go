package controllers

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/KuramaSyu/WerSu-Rest/src/config"
	"github.com/KuramaSyu/WerSu-Rest/src/models"
	"github.com/KuramaSyu/WerSu-Rest/src/proto"
	"github.com/KuramaSyu/WerSu-Rest/src/utils"
	"github.com/authzed/authzed-go/v1"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// looksLikeJWT returns true if the given string has the shape of an HS256
// JWT: three non-empty dot-separated base64url segments. It is intentionally
// cheap (no signature verification) so it can be used as a routing hint
// before callingutils.UnpackAttachmentJWT.
func looksLikeJWT(s string) bool {
	parts := strings.Split(s, ".")
	return len(parts) == 3 && parts[0] != "" && parts[1] != "" && parts[2] != ""
}

type AttachmentController struct {
	AttachmentService *proto.AttachmentServiceClient
	authClient        *authzed.Client
	ImgproxyAddress   *string
	S3Client          *s3.Client
	S3DefaultBucket   string
}

func NewAttachmentController(
	attachmentService *proto.AttachmentServiceClient,
	authClient *authzed.Client,
	imgproxyAddress *string,
	s3Client *s3.Client,
	s3DefaultBucket string,
) *AttachmentController {
	return &AttachmentController{
		AttachmentService: attachmentService,
		authClient:        authClient,
		ImgproxyAddress:   imgproxyAddress,
		S3Client:          s3Client,
		S3DefaultBucket:   s3DefaultBucket,
	}
}

type AttachmentMetadataReply struct {
	Key         string    `json:"key"`
	Filename    string    `json:"filename"`
	Filepath    string    `json:"filepath"`
	ContentType string    `json:"content_type"`
	Size        int64     `json:"size"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
	Sha256      string    `json:"sha256"`
}

type PatchAttachmentMetadataRequest struct {
	Key         string  `form:"key" binding:"required"`
	Filename    *string `form:"filename"`
	ContentType *string `form:"content_type"`
}

type PostAttachmentBody struct {
	Filename    string `json:"filename" binding:"required"`
	Filepath    string `json:"filepath" binding:"required"`
	ContentType string `json:"content_type" binding:"required"`
	Content     []byte `json:"content" binding:"required"`
}

// parameters to retrieve an image
type GetAttachmentRequest struct {
	Key    string  `form:"key" binding:"required"`
	Width  *int    `form:"width"` // *int is used, that nil is an option for not provided
	Height *int    `form:"height"`
	Format *string `form:"format"`
}

// parameters to retrieve metadata of an attachment
type GetAttachmentMetadataRequest struct {
	Key string `form:"key" binding:"required"`
}

// parameters to retrieve metadata of an attachment
type DeleteAttachmentMetadataRequest struct {
	Key string `form:"key" binding:"required"`
}

// query parameters to mint a per-attachment JWT
//
// The key is passed as a query parameter (not a path parameter) because
// attachment keys contain slashes, matching the other attachment routes.
type GetAttachmentTokenQuery struct {
	Key string `form:"key" binding:"required"`
}

// AttachmentTokenReply is the REST body for GET /attachments/token.
type AttachmentTokenReply struct {
	Token string `json:"token" example:"eyJhbGciOiJIUzI1NiJ9...."`
}

func attachmentMetadataReplyFromProto(
	metadata *proto.AttachmentMetadata,
) AttachmentMetadataReply {
	createdAt := time.Time{}
	if metadata.GetCreatedAt() != nil {
		createdAt = metadata.GetCreatedAt().AsTime()
	}

	updatedAt := time.Time{}
	if metadata.GetUpdatedAt() != nil {
		updatedAt = metadata.GetUpdatedAt().AsTime()
	}

	return AttachmentMetadataReply{
		Key:         metadata.GetKey(),
		Filename:    metadata.GetFilename(),
		Filepath:    metadata.GetFilepath(),
		ContentType: metadata.GetContentType(),
		Size:        metadata.GetSize(),
		CreatedAt:   createdAt,
		UpdatedAt:   updatedAt,
		Sha256:      metadata.GetSha256(),
	}
}

// @Summary Create attachment
// @Tags attachments
// @Accept multiplart/form-data
// @Produce json
// @Param file formData file true "Attachment"
// @Success 200 {object} AttachmentMetadataReply
// @Router /attachments [post]
func (ac *AttachmentController) PostAttachment(c *gin.Context) {
	user, code, err := utils.UserFromContext(c)
	if err != nil {
		utils.SetGinError(c, code, fmt.Errorf("not logged in: %w", err))
		return
	}

	file, err := c.FormFile("file")
	if err != nil {
		utils.SetGinError(c, http.StatusBadRequest, err)
		return
	}

	contentType := file.Header.Get("Content-Type")
	if contentType == "" {
		utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("missing Content-Type in file header"))
		return
	}

	fileReader, err := file.Open()
	if err != nil {
		utils.SetGinError(c, http.StatusInternalServerError, fmt.Errorf("Failed to open uploaded file: %s", err.Error()))
		return
	}
	defer fileReader.Close()

	key, err := ac.PutToS3(fileReader)
	if err != nil {
		utils.SetGinError(c, http.StatusInternalServerError, fmt.Errorf("Failed to PUT file: %s", err.Error()))
		return
	}

	attachment, err := (*ac.AttachmentService).PostAttachment(
		c,
		&proto.PostAttachmentRequest{
			Filename:    file.Filename,
			Filepath:    key,
			ContentType: contentType,
			UserId:      user.ID,
		},
	)
	if err != nil {
		utils.SetGinError(c, http.StatusInternalServerError, err)
		return
	}

	c.JSON(
		http.StatusOK,
		attachmentMetadataReplyFromProto(attachment.GetMetadata()),
	)
}

// @Summary Update attachment metadata
// @Tags attachments
// @Accept json
// @Produce json
// @Param metadata body PatchAttachmentMetadataRequest true "Attachment metadata"
// @Success 200 {object} AttachmentMetadataReply
// @Router /attachments/metadata [patch]
func (ac *AttachmentController) PatchAttachmentMetadata(c *gin.Context) {
	user, code, err := utils.UserFromContext(c)
	if err != nil {
		utils.SetGinError(c, code, fmt.Errorf("not logged in: %w", err))
		return
	}

	request := &proto.UpdateAttachmentMetadataRequest{}
	request.UserId = user.ID

	var params PatchAttachmentMetadataRequest
	if err := c.ShouldBindQuery(&params); err != nil {
		utils.SetGinError(c, http.StatusBadRequest, err)
		return
	}
	key, err := url.QueryUnescape(params.Key)
	if err != nil {
		utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("invalid attachment key: %w", err))
		return
	} else if params.Key == "" {
		utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("parameter key can't be empty"))
		return
	}
	request.Key = key

	if params.Filename != nil {
		filename, err := url.QueryUnescape(*params.Filename)
		if err != nil {
			utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("invalid attachment filename: %w", err))
			return
		} else if params.Key == "" {
			utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("parameter filename can't be empty"))
			return
		}
		request.Filename = filename
	}

	if params.ContentType != nil {
		request.ContentType = *params.ContentType
	}

	attachment, err := (*ac.AttachmentService).UpdateAttachmentMetadata(
		c, request,
	)
	if err != nil {
		utils.SetGinError(c, http.StatusInternalServerError, err)
		return
	}

	c.JSON(
		http.StatusOK,
		attachmentMetadataReplyFromProto(attachment),
	)
}

// @Summary Get attachment
// @Tags attachments
// @Produce application/octet-stream
// @Param key path string true "Attachment key"
// @Success 200 {file} binary
// @Router /attachments/{key} [get]
func (ac *AttachmentController) GetAttachment(c *gin.Context) {
	user, code, err := utils.UserFromContext(c)
	if err != nil {
		utils.SetGinError(c, code, fmt.Errorf("not logged in: %w", err))
		return
	}

	key := c.Query("key")
	if key == "" {
		utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("missing attachment key"))
		return
	}

	// get metadata first - this also does permision check
	metadata, err := (*ac.AttachmentService).GetAttachmentMetadata(
		c,
		&proto.GetAttachmentMetadataRequest{
			Key:    key,
			UserId: user.ID,
		},
	)
	if err != nil {
		utils.SetGinError(c, http.StatusInternalServerError, err)
		return
	}

	// get object directly from S3 out of performance reasons (S3 is faster then gRPC)
	ctx := context.Background()
	object, err := ac.S3Client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: &ac.S3DefaultBucket,
		Key:    &key,
	})
	if err != nil {
		utils.SetGinError(c, http.StatusInternalServerError, fmt.Errorf("Failed to get file from S3: %s", err.Error()))
		return
	}

	// read content of file
	defer object.Body.Close()
	content, err := io.ReadAll(object.Body)
	if err != nil {
		utils.SetGinError(c, http.StatusInternalServerError, fmt.Errorf("Failed to read file content: %s", err.Error()))
		return
	}

	c.Header(
		"Content-Disposition",
		fmt.Sprintf(`attachment; filename="%s"`, metadata.GetFilename()),
	)

	c.Data(
		http.StatusOK,
		metadata.GetContentType(),
		content,
	)
}

// @Summary Get attachment
// @Tags attachments
// @Produce image/jpeg,image/png,image/webp
// @Param key query string true "Attachment key (or JWT minted for an attachment key)"
// @Param width query int false "Resize width"
// @Param height query int false "Resize height"
// @Param format query string false "Output format (jpeg,png,webp)"
// @Success 200 {file} binary
// @Router /attachments [get]
func (ac *AttachmentController) GetImage(c *gin.Context) {
	user, code, err := utils.UserFromContext(c)
	if err != nil {
		utils.SetGinError(c, code, fmt.Errorf("not logged in: %w", err))
		return
	}

	var params GetAttachmentRequest
	if err := c.ShouldBindQuery(&params); err != nil {
		utils.SetGinError(c, http.StatusBadRequest, err)
		return
	}
	params.Key, err = url.QueryUnescape(params.Key)
	if err != nil {
		utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("invalid attachment key: %w", err))
		return
	}

	// a public user who asked
	if looksLikeJWT(params.Key) {
		claims, code, err := utils.UnpackAttachmentJWT(params.Key, config.AppConfig.JwtSecret)
		if err != nil {
			utils.SetGinError(c, code, fmt.Errorf("attachment JWT: %w", err))
			return
		}
		user = &models.User{ID: claims.Subject}
		params.Key = claims.Att
	} else {
		// JWTs in this case also grent permission, hence only here a check
		// check if user has permission to view this attachment
		hasPermission, err := utils.HasPermission(ac.authClient, "attachment", params.Key, "view", "user", user.ID)
		if err != nil {
			log.Printf("Error while fetching permission on attachment %s: %s", params.Key, err.Error())
			utils.SetGinError(c, http.StatusInternalServerError, fmt.Errorf("Error while fetching permission: %s", err.Error()))
			return
		} else if !hasPermission {
			log.Printf("User %s does not have permission to view attachment %s", user.ID, params.Key)
			utils.SetGinError(c, http.StatusForbidden, fmt.Errorf("user does not have permission to view this attachment"))
			return
		}
	}

	url := ac.buildImgproxyURL(&params.Key, params.Width, params.Height, params.Format)
	log.Printf("Make ImgProxy request to %s", url)

	// attachment, err := (*ac.AttachmentService).GetAttachment(
	// 	c,
	// 	&proto.GetAttachmentRequest{
	// 		Key:    params.Key,
	// 		UserId: user.ID,
	// 	},
	// )
	resp, err := http.Get(url)
	if err != nil {
		utils.SetGinError(c, http.StatusInternalServerError, err)
		return
	}
	defer resp.Body.Close()

	// copy header
	for k, values := range resp.Header {
		for _, v := range values {
			c.Writer.Header().Add(k, v)
		}
	}

	// copy status code
	c.Status(resp.StatusCode)

	// copy image content to response body
	_, err = io.Copy(c.Writer, resp.Body)
	if err != nil {
		utils.SetGinError(c, http.StatusInternalServerError, err)
		return
	}

}

// @Summary Get attachment metadata
// @Tags attachments
// @Produce json
// @Param key path string true "Attachment key"
// @Success 200 {object} AttachmentMetadataReply
// @Router /attachments/{key}/metadata [get]
func (ac *AttachmentController) GetAttachmentMetadata(c *gin.Context) {
	user, code, err := utils.UserFromContext(c)
	if err != nil {
		utils.SetGinError(c, code, fmt.Errorf("not logged in: %w", err))
		return
	}

	var params GetAttachmentMetadataRequest
	if err := c.ShouldBindQuery(&params); err != nil {
		utils.SetGinError(c, http.StatusBadRequest, err)
		return
	}
	params.Key, err = url.QueryUnescape(params.Key)
	if err != nil {
		utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("invalid attachment key: %w", err))
		return
	} else if params.Key == "" {
		utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("parameter key can't be empty"))
		return
	}

	metadata, err := (*ac.AttachmentService).GetAttachmentMetadata(
		c,
		&proto.GetAttachmentMetadataRequest{
			Key:    params.Key,
			UserId: user.ID,
		},
	)
	if err != nil {
		utils.SetGinError(c, http.StatusInternalServerError, err)
		return
	}

	c.JSON(
		http.StatusOK,
		attachmentMetadataReplyFromProto(metadata),
	)
}

// GetAttachmentToken mints a per-attachment JWT for the authenticated caller.
//
// This is aimed at live collaboration: when a new image is uploaded into a
// note while other peers (in particular public/guest editors) are already
// editing it, those peers never received a token for the new attachment in
// their initial GetNote response (its id_token_map only covers the
// attachments that existed at fetch time). This route lets such a peer
// request a JWT for that newly added attachment on demand, after which the
// token can be used wherever an attachment access JWT is accepted.
//
// @Summary Mint an attachment access JWT
// @Description Mints a per-attachment JWT for the authenticated caller. Intended for live-collaboration peers (especially public/guest editors) who did not receive a token for a newly uploaded attachment in their initial GetNote response and therefore need to request one on demand.
// @Tags attachments
// @Produce json
// @Param key query string true "Attachment key" example(attachments/0195f8f4-1167-7f89-b5ec-b40a8f08f4cb)
// @Success 200 {object} AttachmentTokenReply
// @Failure 400 {object} map[string]string
// @Failure 401 {object} map[string]string
// @Failure 403 {object} map[string]string
// @Failure 404 {object} map[string]string
// @Failure 500 {object} map[string]string
// @Router /attachments/token [get]
func (ac *AttachmentController) GetAttachmentToken(c *gin.Context) {
	user, code, err := utils.UserFromContext(c)
	if err != nil {
		utils.SetGinError(c, code, fmt.Errorf("not logged in: %w", err))
		return
	}

	var params GetAttachmentTokenQuery
	if err := c.ShouldBindQuery(&params); err != nil {
		utils.SetGinError(c, http.StatusBadRequest, err)
		return
	}

	key, err := url.QueryUnescape(params.Key)
	if err != nil {
		utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("invalid attachment key: %w", err))
		return
	} else if key == "" {
		utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("parameter key can't be empty"))
		return
	}

	response, err := (*ac.AttachmentService).GetAttachmentToken(
		c,
		&proto.GetAttachmentTokenRequest{
			AttachmentKey: key,
			UserId:        user.ID,
		},
	)
	if err != nil {
		utils.SetGinError(c, http.StatusInternalServerError, err)
		return
	}

	c.JSON(http.StatusOK, AttachmentTokenReply{Token: response.GetToken()})
}

// @Summary Delete attachment
// @Tags attachments
// @Produce json
// @Param key path string true "Attachment key"
// @Success 200 {object} proto.DeleteAttachmentResponse
// @Router /attachments/{key} [delete]
func (ac *AttachmentController) DeleteAttachment(c *gin.Context) {
	user, code, err := utils.UserFromContext(c)
	if err != nil {
		utils.SetGinError(c, code, fmt.Errorf("not logged in: %w", err))
		return
	}

	var params DeleteAttachmentMetadataRequest
	if err := c.ShouldBindQuery(&params); err != nil {
		utils.SetGinError(c, http.StatusBadRequest, err)
		return
	}
	params.Key, err = url.QueryUnescape(params.Key)
	if err != nil {
		utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("invalid attachment key: %w", err))
		return
	} else if params.Key == "" {
		utils.SetGinError(c, http.StatusBadRequest, fmt.Errorf("parameter key can't be empty"))
		return
	}

	log.Printf("request with key %s", params.Key)

	response, err := (*ac.AttachmentService).DeleteAttachment(
		c,
		&proto.DeleteAttachmentRequest{
			Key:    params.Key,
			UserId: user.ID,
		},
	)
	if err != nil {
		utils.SetGinError(c, http.StatusInternalServerError, err)
		return
	}

	c.JSON(http.StatusOK, response)
}

// puts an attachment to S3 and returns the S3 key (excluding bucket)
func (ac *AttachmentController) PutToS3(file io.Reader) (string, error) {
	// generate uuidv7 key for attachment
	id, err := uuid.NewV7()
	if err != nil {
		return "", err
	}

	key := fmt.Sprintf("attachments/%s", id.String())
	ctx := context.Background()
	_, err = ac.S3Client.PutObject(ctx, &s3.PutObjectInput{
		Bucket: &ac.S3DefaultBucket,
		Key:    &key,
		Body:   file,
	})
	if err != nil {
		return "", err
	}
	return key, nil
}

// buildImgproxyURL constructs the imgproxy processing URL for an attachment.
// The bucket is sourced from the configured default S3 bucket
// (GARAGE_DEFAULT_BUCKET) rather than hardcoded, so the controller respects
// whatever bucket name the deployment has been configured with.
func (ac *AttachmentController) buildImgproxyURL(
	attachment *string,
	width *int,
	height *int,
	format *string,
) string {
	// imgproxy expects processing options as slash-separated URL parts:
	// /insecure/<option>/<option>/plain/s3://<bucket>/<key>
	options := make([]string, 0, 2)

	switch {
	case width != nil && height != nil:
		options = append(options, fmt.Sprintf("rs:fit:%d:%d:0", *width, *height))
	case width != nil:
		options = append(options, fmt.Sprintf("rs:fit:%d:0:0", *width))
	case height != nil:
		options = append(options, fmt.Sprintf("rs:fit:0:%d:0", *height))
	}

	outputFormat := "webp"
	if format != nil && *format != "" {
		outputFormat = *format
	}
	options = append(options, "f:"+outputFormat)

	bucket := ac.S3DefaultBucket
	key := strings.TrimPrefix(*attachment, "/")
	s3Part := fmt.Sprintf("plain/s3://%s/%s", bucket, key)

	return *ac.ImgproxyAddress + "/insecure/" + strings.Join(options, "/") + "/" + s3Part
}
