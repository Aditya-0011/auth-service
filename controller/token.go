package controller

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"auth/internal/secret"

	"github.com/Aditya-0011/infra-common/contracts/go/auth"
	"github.com/jackc/pgx/v5"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func (s *Server) ListAccessTokens(ctx context.Context, req *auth.UserRequest) (*auth.AccessTokensResponse, error) {
	rows, err := s.pool.Query(ctx, `
		select id, name, token_hint, scopes, folders, createdAt, expiresAt, lastUsedAt, coalesce(client_id, '')
		from account.access_token t
		where userId = $1
		  and (client_id is null or exists (select 1 from account.oauth_token o where o.tokenId = t.id))
		order by createdAt desc, id desc`, req.GetUserId())
	if err != nil {
		return nil, internal(ctx, "listing access tokens", err)
	}
	tokens, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (*auth.AccessToken, error) {
		var (
			token     auth.AccessToken
			createdAt time.Time
			expiresAt time.Time
			lastUsed  *time.Time
		)
		if err := row.Scan(&token.Id, &token.Name, &token.Hint, &token.Scopes, &token.Folders, &createdAt, &expiresAt, &lastUsed, &token.ClientId); err != nil {
			return nil, err
		}
		token.CreatedAt = timestamppb.New(createdAt)
		token.ExpiresAt = timestamppb.New(expiresAt)
		if lastUsed != nil {
			token.LastUsedAt = timestamppb.New(*lastUsed)
		}
		return &token, nil
	})
	if err != nil {
		return nil, internal(ctx, "listing access tokens", err)
	}
	return &auth.AccessTokensResponse{Tokens: tokens}, nil
}

func (s *Server) CreateAccessToken(ctx context.Context, req *auth.CreateAccessTokenRequest) (*auth.CreateAccessTokenResponse, error) {
	token, err := secret.NewAccessToken()
	if err != nil {
		return nil, internal(ctx, "generating access token", err)
	}

	var (
		id        *int32
		createdAt *time.Time
		expiresAt *time.Time
		outcode   int16
	)
	err = s.pool.QueryRow(ctx,
		`select tokenId, tokenCreatedAt, tokenExpiresAt, outcode from account.create_access_token($1, $2, $3, $4, $5, $6, $7)`,
		req.GetUserId(), req.GetName(), token.Hash, token.Hint, req.GetScopes(), req.GetFolders(), req.GetExpiresInDays(),
	).Scan(&id, &createdAt, &expiresAt, &outcode)
	if err != nil {
		return nil, internal(ctx, "creating access token", err)
	}

	switch outcode {
	case outSuccess:
		return &auth.CreateAccessTokenResponse{
			Secret: token.Plaintext,
			Token: &auth.AccessToken{
				Id:        *id,
				Name:      req.GetName(),
				Hint:      token.Hint,
				Scopes:    req.GetScopes(),
				Folders:   req.GetFolders(),
				CreatedAt: timestamppb.New(*createdAt),
				ExpiresAt: timestamppb.New(*expiresAt),
			},
		}, nil
	case outNotFound:
		return nil, ErrUserNotFound
	case outLimit:
		return nil, ErrTokenLimit
	default:
		return nil, ErrInternal
	}
}

func (s *Server) UpdateAccessToken(ctx context.Context, req *auth.UpdateAccessTokenRequest) (*auth.SimpleResponse, error) {
	outcode, err := s.callOutcode(ctx, "updating access token",
		`select outcode from account.update_access_token($1, $2, $3, $4, $5)`,
		req.GetId(), req.GetUserId(), req.GetName(), req.GetScopes(), req.GetFolders())
	if err != nil {
		return nil, err
	}
	return tokenResult(outcode, "Access token updated")
}

func (s *Server) RevokeAccessToken(ctx context.Context, req *auth.RevokeAccessTokenRequest) (*auth.SimpleResponse, error) {
	outcode, err := s.callOutcode(ctx, "revoking access token",
		`select outcode from account.revoke_access_token($1, $2)`, req.GetId(), req.GetUserId())
	if err != nil {
		return nil, err
	}
	return tokenResult(outcode, "Access token revoked")
}

func tokenResult(outcode int16, message string) (*auth.SimpleResponse, error) {
	switch outcode {
	case outSuccess:
		return &auth.SimpleResponse{Message: message}, nil
	case outNotFound:
		return nil, ErrTokenNotFound
	default:
		return nil, ErrInternal
	}
}

func (s *Server) ValidateAccessToken(ctx context.Context, req *auth.ValidateAccessTokenRequest) (*auth.AccessTokenIdentity, error) {
	var (
		res    auth.AccessTokenIdentity
		userID int32
	)
	err := s.pool.QueryRow(ctx,
		`select id, userId, name, scopes, folders
		 from account.access_token
		 where expiresAt > now()
		   and (token_hash = $1
		        or id = (select o.tokenId from account.oauth_token o where o.token_hash = $1 and o.kind = 1 and o.expiresAt > now()))`,
		secret.Hash(req.GetToken()),
	).Scan(&res.TokenId, &userID, &res.Name, &res.Scopes, &res.Folders)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, internal(ctx, "validating access token", err)
	}

	res.Identity, err = s.loadIdentity(ctx, userID)
	if errors.Is(err, ErrUserNotFound) || errors.Is(err, ErrAccountDisabled) {
		return nil, ErrInvalidToken
	}
	if err != nil {
		return nil, err
	}
	if res.Identity.GetMustChangePassword() {
		return nil, ErrInvalidToken
	}

	if _, err := s.callOutcode(ctx, "recording access token use", `select outcode from account.touch_access_token($1)`, res.TokenId); err != nil {
		slog.LogAttrs(ctx, slog.LevelWarn, "recording access token use failed")
	}
	return &res, nil
}
