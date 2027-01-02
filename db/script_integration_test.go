//go:build integration

package db

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"auth/controller"

	"github.com/Aditya-0011/infra-common/contracts/go/auth"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func setup(t *testing.T) *pgxpool.Pool {
	t.Helper()
	url := os.Getenv("AUTH_TEST_POSTGRES_URL")
	if url == "" {
		t.Skip("AUTH_TEST_POSTGRES_URL is not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	script, err := os.ReadFile("../sql/script.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `drop schema if exists account cascade`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(script)); err != nil {
		t.Fatalf("loading script: %v", err)
	}
	return pool
}

func outcode(t *testing.T, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, query string, args ...any) int16 {
	t.Helper()
	var code int16
	if err := q.QueryRow(context.Background(), query, args...).Scan(&code); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return code
}

func createUser(t *testing.T, pool *pgxpool.Pool, email string, role int16, projects []int32) int32 {
	t.Helper()
	var id int32
	var code int16
	err := pool.QueryRow(context.Background(),
		`select id, outcode from account.create_user($1, '\x01', $2, false, null, $3)`, email, role, projects,
	).Scan(&id, &code)
	if err != nil || code != -1 {
		t.Fatalf("create_user(%s): code %d, err %v", email, code, err)
	}
	return id
}

func projectID(t *testing.T, pool *pgxpool.Pool, slug string) int32 {
	t.Helper()
	var id int32
	if err := pool.QueryRow(context.Background(), `select id from account.project where slug = $1`, slug).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func begin(t *testing.T, pool *pgxpool.Pool) pgx.Tx {
	t.Helper()
	tx, err := pool.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}

func waitForLockWait(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		if err := pool.QueryRow(context.Background(),
			`select count(*) from pg_stat_activity where wait_event_type = 'Lock' and datname = current_database()`,
		).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("no session started waiting on a lock")
}

func TestRehashDoesNotOverwriteNewerPassword(t *testing.T) {
	pool := setup(t)
	id := createUser(t, pool, "user@example.com", 2, nil)

	if code := outcode(t, pool, `select outcode from account.set_password($1, '\x02')`, id); code != -1 {
		t.Fatalf("set_password: %d", code)
	}
	if code := outcode(t, pool, `select outcode from account.rehash_password($1, '\x01', '\x03')`, id); code != 1 {
		t.Fatalf("stale rehash: got %d, want 1", code)
	}
	var stored []byte
	if err := pool.QueryRow(context.Background(), `select password from account.creds where id = $1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if string(stored) != "\x02" {
		t.Fatalf("password was overwritten: %x", stored)
	}
	if code := outcode(t, pool, `select outcode from account.rehash_password($1, '\x02', '\x04')`, id); code != -1 {
		t.Fatalf("current rehash: got %d, want -1", code)
	}
}

func TestCreateUserWaitsForProjectDelete(t *testing.T) {
	pool := setup(t)
	ctx := context.Background()
	if code := outcode(t, pool, `select outcode from account.edit_project(-1, 'extra', 'Extra', '', 'https://x.test', 'box', 1::smallint)`); code != -1 {
		t.Fatalf("edit_project: %d", code)
	}
	extra := projectID(t, pool, "extra")

	tx := begin(t, pool)
	if code := outcode(t, tx, `select outcode from account.delete_project($1)`, extra); code != -1 {
		t.Fatalf("delete_project: %d", code)
	}

	done := make(chan int16, 1)
	go func() {
		var id int32
		var code int16
		_ = pool.QueryRow(ctx, `select id, outcode from account.create_user('late@example.com', '\x01', 2::smallint, false, null, $1)`,
			[]int32{extra}).Scan(&id, &code)
		done <- code
	}()
	waitForLockWait(t, pool)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != 1 {
		t.Fatalf("create_user: got %d, want 1", code)
	}

	var orphans int
	if err := pool.QueryRow(ctx, `select count(*) from account.project_access where projectId = $1`, extra).Scan(&orphans); err != nil {
		t.Fatal(err)
	}
	if orphans != 0 {
		t.Fatalf("found %d orphan project_access rows", orphans)
	}
}

func TestSingleAdministrator(t *testing.T) {
	pool := setup(t)
	createUser(t, pool, "admin@example.com", 1, nil)
	var id int32
	var code int16
	if err := pool.QueryRow(context.Background(),
		`select id, outcode from account.create_user('second@example.com', '\x01', 1::smallint, false, null, '{}')`,
	).Scan(&id, &code); err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("second admin: got %d, want 0", code)
	}
}

func TestEmailIsCaseInsensitive(t *testing.T) {
	pool := setup(t)
	createUser(t, pool, " Mixed@Example.com ", 2, nil)
	var stored string
	if err := pool.QueryRow(context.Background(), `select email from account.creds`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "mixed@example.com" {
		t.Fatalf("stored email %q", stored)
	}
	var id int32
	var code int16
	if err := pool.QueryRow(context.Background(),
		`select id, outcode from account.create_user('MIXED@example.com', '\x01', 2::smallint, false, null, '{}')`,
	).Scan(&id, &code); err != nil {
		t.Fatal(err)
	}
	if code != 0 {
		t.Fatalf("duplicate email: got %d, want 0", code)
	}
}

func TestRotateKeyWaitsForAccessRevoke(t *testing.T) {
	pool := setup(t)
	ctx := context.Background()
	id := createUser(t, pool, "tenant@example.com", 2, []int32{projectID(t, pool, "manager")})

	tx := begin(t, pool)
	if code := outcode(t, tx, `select outcode from account.set_user_projects($1, '{}')`, id); code != -1 {
		t.Fatalf("set_user_projects: %d", code)
	}

	done := make(chan int16, 1)
	go func() {
		var code int16
		_ = pool.QueryRow(ctx, `select outcode from account.rotate_key($1, 'hash', 'hint')`, id).Scan(&code)
		done <- code
	}()
	waitForLockWait(t, pool)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if code := <-done; code != 3 {
		t.Fatalf("rotate_key: got %d, want 3", code)
	}
}

func TestKeyTimestamps(t *testing.T) {
	pool := setup(t)
	ctx := context.Background()
	id := createUser(t, pool, "admin@example.com", 1, nil)

	if code := outcode(t, pool, `select outcode from account.rotate_key($1, 'hash', 'hint')`, id); code != -1 {
		t.Fatalf("rotate_key: %d", code)
	}
	var rotated time.Time
	if err := pool.QueryRow(ctx, `select key_updated_at from account.creds where id = $1`, id).Scan(&rotated); err != nil {
		t.Fatal(err)
	}
	if code := outcode(t, pool, `select outcode from account.set_password($1, '\x05')`, id); code != -1 {
		t.Fatalf("set_password: %d", code)
	}
	var after time.Time
	if err := pool.QueryRow(ctx, `select key_updated_at from account.creds where id = $1`, id).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !after.Equal(rotated) {
		t.Fatal("set_password changed key_updated_at")
	}
	if code := outcode(t, pool, `select outcode from account.revoke_key($1)`, id); code != -1 {
		t.Fatalf("revoke_key: %d", code)
	}
	var cleared *time.Time
	if err := pool.QueryRow(ctx, `select key_updated_at from account.creds where id = $1`, id).Scan(&cleared); err != nil {
		t.Fatal(err)
	}
	if cleared != nil {
		t.Fatal("revoke_key kept key_updated_at")
	}
}

func TestExpiredTemporaryPasswordCannotCompleteFirstLogin(t *testing.T) {
	pool := setup(t)
	ctx := context.Background()
	var id int32
	var code int16
	if err := pool.QueryRow(ctx,
		`select id, outcode from account.create_user('new@example.com', '\x01', 2::smallint, true, now() - interval '1 minute', '{}')`,
	).Scan(&id, &code); err != nil || code != -1 {
		t.Fatalf("create_user: %d %v", code, err)
	}
	if code := outcode(t, pool, `select outcode from account.complete_first_login($1, '\x02', array['a'])`, id); code != 3 {
		t.Fatalf("complete_first_login: got %d, want 3", code)
	}
}

func TestBuiltinProjectsAreProtected(t *testing.T) {
	pool := setup(t)
	manager := projectID(t, pool, "manager")
	if code := outcode(t, pool, `select outcode from account.delete_project($1)`, manager); code != 3 {
		t.Fatalf("delete manager: got %d, want 3", code)
	}
	if code := outcode(t, pool,
		`select outcode from account.edit_project($1, 'renamed', 'Manager', '', 'https://x.test', 'box', 1::smallint)`, manager); code != 3 {
		t.Fatalf("rename manager: got %d, want 3", code)
	}
	if code := outcode(t, pool,
		`select outcode from account.edit_project($1, 'manager', 'Content', '', 'https://x.test', 'box', 2::smallint)`, manager); code != -1 {
		t.Fatalf("edit manager details: got %d, want -1", code)
	}
}

func TestInvalidStatusIsRejected(t *testing.T) {
	pool := setup(t)
	id := createUser(t, pool, "tenant@example.com", 2, nil)
	if code := outcode(t, pool, `select outcode from account.set_user_status($1, 3::smallint)`, id); code != 3 {
		t.Fatalf("set_user_status: got %d, want 3", code)
	}
}

func permissionID(t *testing.T, pool *pgxpool.Pool, project, slug string) int32 {
	t.Helper()
	var id int32
	if err := pool.QueryRow(context.Background(), `
		select pm.id from account.permission pm join account.project p on p.id = pm.projectId
		where p.slug = $1 and pm.slug = $2`, project, slug).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

func grants(t *testing.T, pool *pgxpool.Pool, userID int32) []int32 {
	t.Helper()
	var ids []int32
	if err := pool.QueryRow(context.Background(),
		`select array(select permissionId from account.user_permission where userId = $1 order by permissionId)`, userID,
	).Scan(&ids); err != nil {
		t.Fatal(err)
	}
	return ids
}

func createUserWithPermissions(t *testing.T, pool *pgxpool.Pool, email string, projects, perms []int32) (int32, int16) {
	t.Helper()
	var id int32
	var code int16
	if err := pool.QueryRow(context.Background(),
		`select id, outcode from account.create_user($1, '\x01', 2::smallint, false, null, $2, $3)`, email, projects, perms,
	).Scan(&id, &code); err != nil {
		t.Fatal(err)
	}
	return id, code
}

func TestToolsProjectIsSeededAndProtected(t *testing.T) {
	pool := setup(t)
	if _, err := pool.Exec(context.Background(), string(mustRead(t, "../sql/script.sql"))); err != nil {
		t.Fatalf("re-running script: %v", err)
	}
	var count int
	if err := pool.QueryRow(context.Background(), `
		select count(*) from account.permission pm join account.project p on p.id = pm.projectId
		where p.slug = 'tools' and pm.slug in ('folio', 'folio-publish', 'stencil')`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 3 {
		t.Fatalf("tools permissions: got %d, want 3", count)
	}

	tools := projectID(t, pool, "tools")
	if code := outcode(t, pool, `select outcode from account.delete_project($1)`, tools); code != 3 {
		t.Fatalf("delete tools: got %d, want 3", code)
	}
	if code := outcode(t, pool,
		`select outcode from account.edit_project($1, 'utilities', 'Tools', '', 'https://x.test', 'code', 1::smallint)`, tools); code != 3 {
		t.Fatalf("rename tools: got %d, want 3", code)
	}
}

func TestPermissionsMustBelongToGrantedProjects(t *testing.T) {
	pool := setup(t)
	tools := projectID(t, pool, "tools")
	manager := projectID(t, pool, "manager")
	folio := permissionID(t, pool, "tools", "folio")
	stencil := permissionID(t, pool, "tools", "stencil")

	if _, code := createUserWithPermissions(t, pool, "a@example.com", []int32{manager}, []int32{folio}); code != 4 {
		t.Fatalf("create_user with permission outside projects: got %d, want 4", code)
	}
	if _, code := createUserWithPermissions(t, pool, "b@example.com", []int32{tools}, []int32{999999}); code != 4 {
		t.Fatalf("create_user with unknown permission: got %d, want 4", code)
	}
	var users int
	if err := pool.QueryRow(context.Background(), `select count(*) from account.creds`).Scan(&users); err != nil {
		t.Fatal(err)
	}
	if users != 0 {
		t.Fatalf("rejected create_user left %d users", users)
	}

	id, code := createUserWithPermissions(t, pool, "c@example.com", []int32{tools}, []int32{folio, folio})
	if code != -1 {
		t.Fatalf("create_user: got %d, want -1", code)
	}
	if got := grants(t, pool, id); !slices.Equal(got, []int32{folio}) {
		t.Fatalf("grants = %v, want [%d]", got, folio)
	}

	if code := outcode(t, pool, `select outcode from account.set_user_projects($1, $2, $3)`, id, []int32{manager}, []int32{stencil}); code != 4 {
		t.Fatalf("set_user_projects with permission outside projects: got %d, want 4", code)
	}
	var access []int32
	if err := pool.QueryRow(context.Background(),
		`select array(select projectId from account.project_access where userId = $1)`, id).Scan(&access); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(access, []int32{tools}) || !slices.Equal(grants(t, pool, id), []int32{folio}) {
		t.Fatalf("rejected set_user_projects changed access %v / grants %v", access, grants(t, pool, id))
	}

	if code := outcode(t, pool, `select outcode from account.set_user_projects($1, $2, $3)`, id, []int32{tools, manager}, []int32{stencil}); code != -1 {
		t.Fatalf("set_user_projects: got %d, want -1", code)
	}
	if got := grants(t, pool, id); !slices.Equal(got, []int32{stencil}) {
		t.Fatalf("grants = %v, want [%d]", got, stencil)
	}

	if code := outcode(t, pool, `select outcode from account.set_user_projects($1, $2)`, id, []int32{manager}); code != -1 {
		t.Fatalf("set_user_projects without permissions: got %d, want -1", code)
	}
	if got := grants(t, pool, id); len(got) != 0 {
		t.Fatalf("revoking tools kept grants %v", got)
	}
}

func TestDeletesCascadeToGrants(t *testing.T) {
	pool := setup(t)
	ctx := context.Background()
	if code := outcode(t, pool, `select outcode from account.edit_project(-1, 'extra', 'Extra', '', 'https://x.test', 'box', 1::smallint)`); code != -1 {
		t.Fatalf("edit_project: %d", code)
	}
	extra := projectID(t, pool, "extra")
	var extraPerm int32
	if err := pool.QueryRow(ctx,
		`insert into account.permission(projectId, slug, name) values ($1, 'thing', 'Thing') returning id`, extra).Scan(&extraPerm); err != nil {
		t.Fatal(err)
	}
	tools := projectID(t, pool, "tools")
	folio := permissionID(t, pool, "tools", "folio")

	keep, code := createUserWithPermissions(t, pool, "keep@example.com", []int32{extra, tools}, []int32{extraPerm, folio})
	if code != -1 {
		t.Fatalf("create_user: %d", code)
	}
	gone, code := createUserWithPermissions(t, pool, "gone@example.com", []int32{tools}, []int32{folio})
	if code != -1 {
		t.Fatalf("create_user: %d", code)
	}

	if code := outcode(t, pool, `select outcode from account.delete_project($1)`, extra); code != -1 {
		t.Fatalf("delete_project: %d", code)
	}
	var perms int
	if err := pool.QueryRow(ctx, `select count(*) from account.permission where projectId = $1`, extra).Scan(&perms); err != nil {
		t.Fatal(err)
	}
	if perms != 0 {
		t.Fatalf("delete_project kept %d permissions", perms)
	}
	if got := grants(t, pool, keep); !slices.Equal(got, []int32{folio}) {
		t.Fatalf("grants after project delete = %v, want [%d]", got, folio)
	}

	if code := outcode(t, pool, `select outcode from account.delete_user($1)`, gone); code != -1 {
		t.Fatalf("delete_user: %d", code)
	}
	if got := grants(t, pool, gone); len(got) != 0 {
		t.Fatalf("delete_user kept grants %v", got)
	}
}

func TestIdentityAndListsCarryPermissions(t *testing.T) {
	pool := setup(t)
	ctx := context.Background()
	srv := controller.NewServer(pool, false)
	tools := projectID(t, pool, "tools")
	manager := projectID(t, pool, "manager")
	folio := permissionID(t, pool, "tools", "folio")

	admin := createUser(t, pool, "admin@example.com", 1, nil)
	tenant, code := createUserWithPermissions(t, pool, "tenant@example.com", []int32{tools, manager}, []int32{folio})
	if code != -1 {
		t.Fatalf("create_user: %d", code)
	}
	plain := createUser(t, pool, "plain@example.com", 2, []int32{tools})

	identity := func(id int32) []string {
		t.Helper()
		res, err := srv.GetIdentity(ctx, &auth.UserRequest{UserId: id})
		if err != nil {
			t.Fatal(err)
		}
		return res.GetPermissions()
	}
	if got := identity(admin); !slices.Equal(got, []string{"tools.folio", "tools.folio-publish", "tools.stencil"}) {
		t.Fatalf("admin permissions = %v", got)
	}
	if got := identity(tenant); !slices.Equal(got, []string{"tools.folio"}) {
		t.Fatalf("tenant permissions = %v", got)
	}
	if got := identity(plain); len(got) != 0 {
		t.Fatalf("plain permissions = %v", got)
	}

	if _, err := pool.Exec(ctx, `update account.project set status = 2 where id = $1`, tools); err != nil {
		t.Fatal(err)
	}
	if got := identity(tenant); len(got) != 0 {
		t.Fatalf("permissions of a project in maintenance = %v", got)
	}
	if _, err := pool.Exec(ctx, `update account.project set status = 1 where id = $1`, tools); err != nil {
		t.Fatal(err)
	}

	projects, err := srv.ListProjects(ctx, &auth.UserRequest{UserId: admin})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range projects.GetProjects() {
		var slugs []string
		for _, pm := range p.GetPermissions() {
			slugs = append(slugs, pm.GetSlug())
		}
		want := []string(nil)
		if p.GetSlug() == "tools" {
			want = []string{"folio", "folio-publish", "stencil"}
		}
		if !slices.Equal(slugs, want) {
			t.Fatalf("project %s permissions = %v, want %v", p.GetSlug(), slugs, want)
		}
	}

	mine, err := srv.ListMyProjects(ctx, &auth.UserRequest{UserId: tenant})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range mine.GetProjects() {
		if p.GetSlug() == "tools" {
			found = len(p.GetPermissions()) == 3
		}
	}
	if !found {
		t.Fatal("ListMyProjects did not include the tools permissions")
	}

	users, err := srv.ListUsers(ctx, &auth.UserRequest{UserId: admin})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users.GetUsers() {
		if u.GetId() == tenant && !slices.Equal(u.GetPermissionIds(), []int32{folio}) {
			t.Fatalf("tenant permission_ids = %v", u.GetPermissionIds())
		}
	}

	_, err = srv.SetUserProjects(ctx, &auth.SetUserProjectsRequest{
		UserId: admin, TargetUserId: tenant, ProjectIds: []int32{manager}, PermissionIds: []int32{folio},
	})
	if !errors.Is(err, controller.ErrInvalidPermission) {
		t.Fatalf("SetUserProjects error = %v, want ErrInvalidPermission", err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
