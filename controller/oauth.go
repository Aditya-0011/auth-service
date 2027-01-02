package controller

import (
	"context"
	"errors"
	"strings"
	"time"

	"auth/internal/secret"

	"github.com/Aditya-0011/infra-common/contracts/go/auth"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const metadataClientScheme = "https://"

func (s *Server) RegisterOAuthClient(ctx context.Context, req *auth.RegisterOAuthClientRequest) (*auth.RegisterOAuthClientResponse, error) {
	id, err := secret.NewClientID()
	if err != nil {
		return nil, internal(ctx, "generating oauth client id", err)
	}
	var (
		clientSecret secret.APIKey
		secretHash   *string
	)
	if req.GetConfidential() {
		if clientSecret, err = secret.NewClientSecret(); err != nil {
			return nil, internal(ctx, "generating oauth client secret", err)
		}
		secretHash = &clientSecret.Hash
	}

	var (
		createdAt *time.Time
		outcode   int16
	)
	err = s.pool.QueryRow(ctx,
		`select clientCreatedAt, outcode from account.register_oauth_client($1, $2, $3, $4)`,
		id, req.GetName(), req.GetRedirectUris(), secretHash,
	).Scan(&createdAt, &outcode)
	if err != nil {
		return nil, internal(ctx, "registering oauth client", err)
	}
	if outcode != outSuccess {
		return nil, ErrInternal
	}
	return &auth.RegisterOAuthClientResponse{
		ClientId:     id,
		ClientSecret: clientSecret.Plaintext,
		CreatedAt:    timestamppb.New(*createdAt),
	}, nil
}

func (s *Server) GetOAuthClient(ctx context.Context, req *auth.GetOAuthClientRequest) (*auth.OAuthClient, error) {
	client := auth.OAuthClient{ClientId: req.GetClientId()}
	err := s.pool.QueryRow(ctx,
		`select name, redirect_uris from account.oauth_client where client_id = $1`, req.GetClientId(),
	).Scan(&client.Name, &client.RedirectUris)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidClient
	}
	if err != nil {
		return nil, internal(ctx, "loading oauth client", err)
	}
	return &client, nil
}

func (s *Server) AuthorizeOAuthClient(ctx context.Context, req *auth.AuthorizeOAuthClientRequest) (*auth.AuthorizeOAuthClientResponse, error) {
	code, err := secret.NewAuthorizationCode()
	if err != nil {
		return nil, internal(ctx, "generating authorization code", err)
	}
	outcode, err := s.callOutcode(ctx, "authorizing oauth client",
		`select outcode from account.authorize_oauth_client($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
		req.GetUserId(), req.GetClientId(), req.GetName(), req.GetScopes(), req.GetFolders(), req.GetExpiresInDays(),
		code.Hash, req.GetRedirectUri(), req.GetCodeChallenge())
	if err != nil {
		return nil, err
	}
	switch outcode {
	case outSuccess:
		return &auth.AuthorizeOAuthClientResponse{Code: code.Plaintext}, nil
	case outNotFound:
		return nil, ErrUserNotFound
	case outLimit:
		return nil, ErrTokenLimit
	default:
		return nil, ErrInternal
	}
}

func (s *Server) ExchangeOAuthCode(ctx context.Context, req *auth.ExchangeOAuthCodeRequest) (*auth.OAuthTokensResponse, error) {
	if err := s.authenticateClient(ctx, req.GetClientId(), req.GetClientSecret()); err != nil {
		return nil, err
	}
	return s.issueTokens(ctx, "exchanging authorization code",
		`select grantedScopes, expiresIn, outcode from account.exchange_oauth_code($3, $4, $5, $6, $1, $2)`,
		secret.Hash(req.GetCode()), req.GetClientId(), req.GetRedirectUri(), secret.CodeChallenge(req.GetCodeVerifier()))
}

func (s *Server) RefreshOAuthToken(ctx context.Context, req *auth.RefreshOAuthTokenRequest) (*auth.OAuthTokensResponse, error) {
	if err := s.authenticateClient(ctx, req.GetClientId(), req.GetClientSecret()); err != nil {
		return nil, err
	}
	return s.issueTokens(ctx, "refreshing oauth token",
		`select grantedScopes, expiresIn, outcode from account.refresh_oauth_token($3, $4, $1, $2)`,
		secret.Hash(req.GetRefreshToken()), req.GetClientId())
}

func (s *Server) RevokeOAuthToken(ctx context.Context, req *auth.RevokeOAuthTokenRequest) (*auth.SimpleResponse, error) {
	if err := s.authenticateClient(ctx, req.GetClientId(), req.GetClientSecret()); err != nil {
		return nil, err
	}
	outcode, err := s.callOutcode(ctx, "revoking oauth token",
		`select outcode from account.revoke_oauth_token($1, $2)`, secret.Hash(req.GetToken()), req.GetClientId())
	if err != nil {
		return nil, err
	}
	return tokenResult(outcode, "Token revoked")
}

func (s *Server) issueTokens(ctx context.Context, action, query string, args ...any) (*auth.OAuthTokensResponse, error) {
	access, err := secret.NewAccessToken()
	if err != nil {
		return nil, internal(ctx, action, err)
	}
	refresh, err := secret.NewRefreshToken()
	if err != nil {
		return nil, internal(ctx, action, err)
	}

	var (
		scopes    []string
		expiresIn *int32
		outcode   int16
	)
	err = s.pool.QueryRow(ctx, query, append([]any{access.Hash, refresh.Hash}, args...)...).Scan(&scopes, &expiresIn, &outcode)
	if err != nil {
		return nil, internal(ctx, action, err)
	}
	switch outcode {
	case outSuccess:
		return &auth.OAuthTokensResponse{
			AccessToken:  access.Plaintext,
			RefreshToken: refresh.Plaintext,
			ExpiresIn:    *expiresIn,
			Scopes:       scopes,
		}, nil
	case outNotFound:
		return nil, ErrInvalidGrant
	default:
		return nil, ErrInternal
	}
}

func (s *Server) authenticateClient(ctx context.Context, clientID, clientSecret string) error {
	if strings.HasPrefix(clientID, metadataClientScheme) {
		return nil
	}
	var hash *string
	err := s.pool.QueryRow(ctx, `select secret_hash from account.oauth_client where client_id = $1`, clientID).Scan(&hash)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInvalidClient
	}
	if err != nil {
		return internal(ctx, "loading oauth client", err)
	}
	if hash != nil && !secret.Matches(clientSecret, *hash) {
		return ErrInvalidClient
	}
	return nil
}
