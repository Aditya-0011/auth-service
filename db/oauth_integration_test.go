//go:build integration

package db

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"auth/controller"

	"github.com/Aditya-0011/infra-common/contracts/go/auth"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	verifier    = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge   = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	redirectURI = "https://client.example/callback"
	metadataID  = "https://client.example/oauth/metadata.json"
)

type oauthEnv struct {
	admin *pgxpool.Pool
	srv   *controller.Server
	owner int32
}

func newOAuth(t *testing.T) oauthEnv {
	t.Helper()
	admin := setup(t)
	cfg, err := pgxpool.ParseConfig(os.Getenv("AUTH_TEST_POSTGRES_URL"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.RuntimeParams["role"] = "auth_service"
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return oauthEnv{admin, controller.NewServer(pool, false), createUser(t, admin, "owner@example.com", 2, []int32{projectID(t, admin, "tools")})}
}

func (e oauthEnv) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := e.admin.Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

func (e oauthEnv) rows(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.admin.QueryRow(t.Context(), `select (select count(*) from account.access_token)
		+ (select count(*) from account.oauth_code) + (select count(*) from account.oauth_token)`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e oauthEnv) authorize(t *testing.T, clientID string) string {
	t.Helper()
	res, err := e.srv.AuthorizeOAuthClient(t.Context(), &auth.AuthorizeOAuthClientRequest{
		UserId: e.owner, ClientId: clientID, Name: "Assistant", RedirectUri: redirectURI, CodeChallenge: challenge,
		ExpiresInDays: 30, Scopes: []string{"folio.read"}, Folders: []string{"AI"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return res.GetCode()
}

func exchange(code, clientID string) *auth.ExchangeOAuthCodeRequest {
	return &auth.ExchangeOAuthCodeRequest{Code: code, ClientId: clientID, RedirectUri: redirectURI, CodeVerifier: verifier}
}

func (e oauthEnv) connect(t *testing.T) *auth.OAuthTokensResponse {
	t.Helper()
	tokens, err := e.srv.ExchangeOAuthCode(t.Context(), exchange(e.authorize(t, metadataID), metadataID))
	if err != nil {
		t.Fatal(err)
	}
	return tokens
}

func (e oauthEnv) refresh(t *testing.T, token string) (*auth.OAuthTokensResponse, error) {
	return e.srv.RefreshOAuthToken(t.Context(), &auth.RefreshOAuthTokenRequest{RefreshToken: token, ClientId: metadataID})
}

func (e oauthEnv) valid(t *testing.T, token string) bool {
	t.Helper()
	res, err := e.srv.ValidateAccessToken(t.Context(), &auth.ValidateAccessTokenRequest{Token: token})
	if err != nil && !errors.Is(err, controller.ErrInvalidToken) {
		t.Fatal(err)
	}
	return err == nil && res.GetIdentity().GetUserId() == e.owner && slices.Equal(res.GetFolders(), []string{"AI"})
}

func TestOAuthConnectionLifecycle(t *testing.T) {
	e := newOAuth(t)
	code := e.authorize(t, metadataID)
	if list, err := e.srv.ListAccessTokens(t.Context(), &auth.UserRequest{UserId: e.owner}); err != nil || len(list.GetTokens()) != 0 {
		t.Fatalf("an unfinished connection is listed: %v, err %v", list, err)
	}
	tokens, err := e.srv.ExchangeOAuthCode(t.Context(), exchange(code, metadataID))
	if err != nil {
		t.Fatal(err)
	}
	if tokens.GetExpiresIn() < 3590 || tokens.GetExpiresIn() > 3600 || !slices.Equal(tokens.GetScopes(), []string{"folio.read"}) {
		t.Fatalf("unexpected tokens: %d %v", tokens.GetExpiresIn(), tokens.GetScopes())
	}
	if !e.valid(t, tokens.GetAccessToken()) || e.valid(t, tokens.GetRefreshToken()) || e.valid(t, code) {
		t.Fatal("only the access token may be used as one")
	}
	for _, value := range []string{code, tokens.GetAccessToken(), tokens.GetRefreshToken()} {
		var leaked bool
		if err := e.admin.QueryRow(t.Context(), `select exists (select 1 from account.oauth_code c where c::text like '%' || $1 || '%')
			or exists (select 1 from account.oauth_token o where o::text like '%' || $1 || '%')`, value).Scan(&leaked); err != nil || leaked {
			t.Fatalf("plaintext stored: %v, err %v", leaked, err)
		}
	}

	next, err := e.refresh(t, tokens.GetRefreshToken())
	if err != nil {
		t.Fatal(err)
	}
	if !e.valid(t, next.GetAccessToken()) || !e.valid(t, tokens.GetAccessToken()) {
		t.Fatal("refreshing must not cut off requests already using the previous access token")
	}

	list, err := e.srv.ListAccessTokens(t.Context(), &auth.UserRequest{UserId: e.owner})
	if err != nil || len(list.GetTokens()) != 1 || list.GetTokens()[0].GetClientId() != metadataID {
		t.Fatalf("list: %v, err %v", list, err)
	}
	if _, err := e.srv.RevokeAccessToken(t.Context(), &auth.RevokeAccessTokenRequest{UserId: e.owner, Id: list.GetTokens()[0].GetId()}); err != nil {
		t.Fatal(err)
	}
	if e.valid(t, next.GetAccessToken()) {
		t.Fatal("a revoked connection still works")
	}
	if _, err := e.refresh(t, next.GetRefreshToken()); !errors.Is(err, controller.ErrInvalidGrant) {
		t.Fatalf("refresh after revoke: %v", err)
	}
	if n := e.rows(t); n != 0 {
		t.Fatalf("%d rows left after revoke", n)
	}
}

func TestOAuthCodeChecks(t *testing.T) {
	e := newOAuth(t)
	code := e.authorize(t, metadataID)
	for name, change := range map[string]func(*auth.ExchangeOAuthCodeRequest){
		"wrong verifier": func(r *auth.ExchangeOAuthCodeRequest) { r.CodeVerifier = strings.Repeat("a", 43) },
		"wrong redirect": func(r *auth.ExchangeOAuthCodeRequest) { r.RedirectUri = "https://evil.example/callback" },
		"other client":   func(r *auth.ExchangeOAuthCodeRequest) { r.ClientId = "https://evil.example/client.json" },
		"unknown code":   func(r *auth.ExchangeOAuthCodeRequest) { r.Code = "mcpc_unknown" },
	} {
		req := exchange(code, metadataID)
		change(req)
		if _, err := e.srv.ExchangeOAuthCode(t.Context(), req); !errors.Is(err, controller.ErrInvalidGrant) {
			t.Errorf("%s: %v", name, err)
		}
	}

	req := exchange(code, metadataID)
	req.RedirectUri = ""
	tokens, err := e.srv.ExchangeOAuthCode(t.Context(), req)
	if err != nil {
		t.Fatalf("OAuth 2.1 clients leave out redirect_uri: %v", err)
	}
	if _, err := e.srv.ExchangeOAuthCode(t.Context(), exchange(code, metadataID)); !errors.Is(err, controller.ErrInvalidGrant) {
		t.Fatalf("second use: %v", err)
	}
	if e.valid(t, tokens.GetAccessToken()) {
		t.Fatal("using a code twice must end the connection")
	}

	late := e.authorize(t, metadataID)
	e.exec(t, `update account.oauth_code set expiresAt = now() - interval '1 second'`)
	if _, err := e.srv.ExchangeOAuthCode(t.Context(), exchange(late, metadataID)); !errors.Is(err, controller.ErrInvalidGrant) {
		t.Fatalf("expired code: %v", err)
	}
}

func TestOAuthRefreshRotation(t *testing.T) {
	e := newOAuth(t)
	first := e.connect(t)

	var (
		wg      sync.WaitGroup
		results [5]*auth.OAuthTokensResponse
	)
	for i := range results {
		wg.Go(func() {
			res, err := e.refresh(t, first.GetRefreshToken())
			if err != nil {
				t.Errorf("parallel refresh: %v", err)
			}
			results[i] = res
		})
	}
	wg.Wait()
	for _, res := range results {
		if !e.valid(t, res.GetAccessToken()) {
			t.Fatal("a parallel refresh returned a dead token")
		}
	}

	if _, err := e.srv.RefreshOAuthToken(t.Context(), &auth.RefreshOAuthTokenRequest{RefreshToken: results[0].GetRefreshToken(), ClientId: "https://evil.example/client.json"}); !errors.Is(err, controller.ErrInvalidGrant) {
		t.Fatalf("refresh by another client: %v", err)
	}
	if _, err := e.refresh(t, results[0].GetAccessToken()); !errors.Is(err, controller.ErrInvalidGrant) {
		t.Fatalf("refresh with an access token: %v", err)
	}

	e.exec(t, `update account.oauth_token set usedAt = usedAt - interval '2 minutes' where usedAt is not null`)
	if _, err := e.refresh(t, first.GetRefreshToken()); !errors.Is(err, controller.ErrInvalidGrant) {
		t.Fatalf("stolen refresh token: %v", err)
	}
	if e.valid(t, results[0].GetAccessToken()) || e.rows(t) != 0 {
		t.Fatal("reusing an old refresh token must end the connection")
	}
}

func TestOAuthStopsWithTheAccount(t *testing.T) {
	for name, change := range map[string]string{
		"expired connection":      `update account.access_token set expiresAt = now() - interval '1 second' where userId = $1`,
		"disabled account":        `update account.creds set status = 2 where id = $1`,
		"pending password change": `update account.creds set must_change_password = true where id = $1`,
		"deleted account":         `select account.delete_user($1)`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newOAuth(t)
			tokens := e.connect(t)
			code := e.authorize(t, metadataID)
			e.exec(t, change, e.owner)
			if e.valid(t, tokens.GetAccessToken()) {
				t.Fatal("the access token still works")
			}
			if _, err := e.refresh(t, tokens.GetRefreshToken()); !errors.Is(err, controller.ErrInvalidGrant) {
				t.Fatalf("refresh: %v", err)
			}
			if _, err := e.srv.ExchangeOAuthCode(t.Context(), exchange(code, metadataID)); !errors.Is(err, controller.ErrInvalidGrant) {
				t.Fatalf("exchange: %v", err)
			}
			if name == "deleted account" && e.rows(t) != 0 {
				t.Fatal("rows left after deleting the user")
			}
		})
	}
}

func TestOAuthRegisteredClients(t *testing.T) {
	e := newOAuth(t)
	register := func(confidential bool) *auth.RegisterOAuthClientResponse {
		t.Helper()
		res, err := e.srv.RegisterOAuthClient(t.Context(), &auth.RegisterOAuthClientRequest{Name: "App", RedirectUris: []string{redirectURI}, Confidential: confidential})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	public, private := register(false), register(true)
	if public.GetClientSecret() != "" || private.GetClientSecret() == "" {
		t.Fatal("only confidential clients get a secret")
	}
	got, err := e.srv.GetOAuthClient(t.Context(), &auth.GetOAuthClientRequest{ClientId: public.GetClientId()})
	if err != nil || got.GetName() != "App" || !slices.Equal(got.GetRedirectUris(), []string{redirectURI}) {
		t.Fatalf("client: %v, err %v", got, err)
	}
	if _, err := e.srv.GetOAuthClient(t.Context(), &auth.GetOAuthClientRequest{ClientId: "client_unknown"}); !errors.Is(err, controller.ErrInvalidClient) {
		t.Fatalf("unknown client: %v", err)
	}

	if _, err := e.srv.ExchangeOAuthCode(t.Context(), exchange(e.authorize(t, public.GetClientId()), public.GetClientId())); err != nil {
		t.Fatalf("public client: %v", err)
	}

	req := exchange(e.authorize(t, private.GetClientId()), private.GetClientId())
	for _, bad := range []string{"", "mcps_wrong"} {
		req.ClientSecret = bad
		if _, err := e.srv.ExchangeOAuthCode(t.Context(), req); !errors.Is(err, controller.ErrInvalidClient) {
			t.Fatalf("secret %q: %v", bad, err)
		}
	}
	req.ClientSecret = private.GetClientSecret()
	tokens, err := e.srv.ExchangeOAuthCode(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	revoke := &auth.RevokeOAuthTokenRequest{Token: tokens.GetRefreshToken(), ClientId: private.GetClientId()}
	if _, err := e.srv.RevokeOAuthToken(t.Context(), revoke); !errors.Is(err, controller.ErrInvalidClient) {
		t.Fatalf("revoke without the secret: %v", err)
	}
	revoke.ClientSecret = private.GetClientSecret()
	if _, err := e.srv.RevokeOAuthToken(t.Context(), revoke); err != nil || e.valid(t, tokens.GetAccessToken()) {
		t.Fatalf("revoke: %v", err)
	}
}

func TestOAuthLimitsAndCleanup(t *testing.T) {
	e := newOAuth(t)
	for range 20 {
		e.authorize(t, metadataID)
	}
	request := &auth.AuthorizeOAuthClientRequest{UserId: e.owner, ClientId: metadataID, Name: "App", RedirectUri: redirectURI, CodeChallenge: challenge, ExpiresInDays: 1, Scopes: []string{"folio.read"}}
	if _, err := e.srv.AuthorizeOAuthClient(t.Context(), request); !errors.Is(err, controller.ErrTokenLimit) {
		t.Fatalf("got %v, want ErrTokenLimit", err)
	}
	e.exec(t, `update account.access_token set createdAt = now() - interval '11 minutes'`)
	if _, err := e.srv.CreateAccessToken(t.Context(), &auth.CreateAccessTokenRequest{UserId: e.owner, Name: "Token", Scopes: []string{"folio.read"}, ExpiresInDays: 1}); err != nil {
		t.Fatalf("abandoned connections must not use up the limit: %v", err)
	}
	if n := e.rows(t); n != 1 {
		t.Fatalf("%d rows left, want 1", n)
	}

	used, err := e.srv.RegisterOAuthClient(t.Context(), &auth.RegisterOAuthClientRequest{Name: "Used", RedirectUris: []string{redirectURI}})
	if err != nil {
		t.Fatal(err)
	}
	e.authorize(t, used.GetClientId())
	e.exec(t, `update account.oauth_client set lastUsedAt = now() - interval '1 year'`)
	e.exec(t, `insert into account.oauth_client(client_id, name, redirect_uris, lastUsedAt)
		select 'old_' || n, 'Old', '{}'::text[], now() - interval '91 days' from generate_series(1, 5) n
		union all select 'new_' || n, 'New', '{}'::text[], now() from generate_series(1, 1200) n`)
	if _, err := e.srv.RegisterOAuthClient(t.Context(), &auth.RegisterOAuthClientRequest{Name: "Latest", RedirectUris: []string{redirectURI}}); err != nil {
		t.Fatal(err)
	}
	var total, kept int
	if err := e.admin.QueryRow(t.Context(), `select count(*), count(*) filter (where client_id = $1) from account.oauth_client`, used.GetClientId()).Scan(&total, &kept); err != nil || total != 1001 || kept != 1 {
		t.Fatalf("clients: %d, used one kept: %d, err %v", total, kept, err)
	}
}
