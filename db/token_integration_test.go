//go:build integration

package db

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"auth/controller"

	"github.com/Aditya-0011/infra-common/contracts/go/auth"
)

func TestAccessTokenLifecycle(t *testing.T) {
	pool := setup(t)
	ctx := context.Background()
	srv := controller.NewServer(pool, false)
	owner := createUser(t, pool, "owner@example.com", 2, []int32{projectID(t, pool, "tools")})
	other := createUser(t, pool, "other@example.com", 2, nil)

	created, err := srv.CreateAccessToken(ctx, &auth.CreateAccessTokenRequest{
		UserId: owner, Name: "Claude", Scopes: []string{"folio.read"}, Folders: []string{"AI"}, ExpiresInDays: 30,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.GetSecret(), "mcp_") {
		t.Fatal("unexpected token format")
	}
	id := created.GetToken().GetId()

	var leaked bool
	if err := pool.QueryRow(ctx, `select exists (select 1 from account.access_token t where t::text like '%' || $1 || '%')`, created.GetSecret()).Scan(&leaked); err != nil {
		t.Fatal(err)
	}
	if leaked {
		t.Fatal("plaintext token was stored")
	}

	validate := func() (*auth.AccessTokenIdentity, error) {
		return srv.ValidateAccessToken(ctx, &auth.ValidateAccessTokenRequest{Token: created.GetSecret()})
	}
	res, err := validate()
	if err != nil {
		t.Fatal(err)
	}
	if res.GetIdentity().GetUserId() != owner || res.GetTokenId() != id || !slices.Equal(res.GetScopes(), []string{"folio.read"}) || !slices.Equal(res.GetFolders(), []string{"AI"}) {
		t.Fatalf("unexpected identity: %v", res)
	}

	list, err := srv.ListAccessTokens(ctx, &auth.UserRequest{UserId: owner})
	if err != nil || len(list.GetTokens()) != 1 || list.GetTokens()[0].GetLastUsedAt() == nil {
		t.Fatalf("list: %v, err %v", list, err)
	}
	if list, err := srv.ListAccessTokens(ctx, &auth.UserRequest{UserId: other}); err != nil || len(list.GetTokens()) != 0 {
		t.Fatalf("other user's list: %v, err %v", list, err)
	}

	update := &auth.UpdateAccessTokenRequest{UserId: other, Id: id, Name: "Stolen", Scopes: []string{"folio.publish"}}
	if _, err := srv.UpdateAccessToken(ctx, update); !errors.Is(err, controller.ErrTokenNotFound) {
		t.Fatalf("update by another user: %v", err)
	}
	if _, err := srv.RevokeAccessToken(ctx, &auth.RevokeAccessTokenRequest{UserId: other, Id: id}); !errors.Is(err, controller.ErrTokenNotFound) {
		t.Fatalf("revoke by another user: %v", err)
	}

	update.UserId = owner
	if _, err := srv.UpdateAccessToken(ctx, update); err != nil {
		t.Fatal(err)
	}
	if res, err = validate(); err != nil || !slices.Equal(res.GetScopes(), []string{"folio.publish"}) || len(res.GetFolders()) != 0 {
		t.Fatalf("after update: %v, err %v", res, err)
	}

	if _, err := srv.RevokeAccessToken(ctx, &auth.RevokeAccessTokenRequest{UserId: owner, Id: id}); err != nil {
		t.Fatal(err)
	}
	if _, err := validate(); !errors.Is(err, controller.ErrInvalidToken) {
		t.Fatalf("after revoke: %v", err)
	}
}

func TestAccessTokenRejected(t *testing.T) {
	for name, change := range map[string]string{
		"expired":                 `update account.access_token set expiresAt = now() - interval '1 second' where userId = $1`,
		"disabled account":        `update account.creds set status = 2 where id = $1`,
		"pending password change": `update account.creds set must_change_password = true where id = $1`,
		"deleted account":         `select account.delete_user($1)`,
	} {
		t.Run(name, func(t *testing.T) {
			pool := setup(t)
			ctx := context.Background()
			srv := controller.NewServer(pool, false)
			owner := createUser(t, pool, "owner@example.com", 2, nil)
			created, err := srv.CreateAccessToken(ctx, &auth.CreateAccessTokenRequest{
				UserId: owner, Name: "Claude", Scopes: []string{"folio.read"}, ExpiresInDays: 1,
			})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := pool.Exec(ctx, change, owner); err != nil {
				t.Fatal(err)
			}
			if _, err := srv.ValidateAccessToken(ctx, &auth.ValidateAccessTokenRequest{Token: created.GetSecret()}); !errors.Is(err, controller.ErrInvalidToken) {
				t.Fatalf("got %v, want ErrInvalidToken", err)
			}
			if name == "deleted account" {
				var left int
				if err := pool.QueryRow(ctx, `select count(*) from account.access_token where userId = $1`, owner).Scan(&left); err != nil || left != 0 {
					t.Fatalf("tokens left after delete: %d, err %v", left, err)
				}
			}
		})
	}
}

func TestAccessTokenLimit(t *testing.T) {
	pool := setup(t)
	ctx := context.Background()
	srv := controller.NewServer(pool, false)
	owner := createUser(t, pool, "owner@example.com", 2, nil)
	req := &auth.CreateAccessTokenRequest{UserId: owner, Name: "Claude", Scopes: []string{"folio.read"}, ExpiresInDays: 1}
	for range 20 {
		if _, err := srv.CreateAccessToken(ctx, req); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := srv.CreateAccessToken(ctx, req); !errors.Is(err, controller.ErrTokenLimit) {
		t.Fatalf("got %v, want ErrTokenLimit", err)
	}
}
