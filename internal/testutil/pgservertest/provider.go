package pgservertest

import (
	"context"
	"errors"
	"net/url"

	"github.com/gokern/werr/v2"
	"github.com/jackc/pgx/v5"
)

// Provider is a Server with the roles this repository's migrations grant to,
// and one login able to run those migrations. The schema-map task uses it: the
// migrations grant to two capability roles that deployment provisions before
// they run, so the disposable server must have them too.
//
// The roles are the ones build/development-logins.sql creates for a developer
// database; only their names matter to a migration, so they are created here
// without login.
type Provider struct {
	superuser      string
	password       string
	maxConnections int
	server         *Server
}

// NewProvider returns a provider whose migration login is superuser with
// password and whose server admits maxConnections clients. The password goes
// into a SQL literal, so it must carry no quote; callers pass a generated hex
// value.
func NewProvider(superuser, password string, maxConnections int) *Provider {
	return &Provider{superuser: superuser, password: password, maxConnections: maxConnections, server: nil}
}

// Start runs the container and creates the roles. The stop it returns is
// non-nil as soon as a container exists, including when a later step fails.
func (p *Provider) Start(ctx context.Context) (func(context.Context) error, error) {
	server, err := Start(ctx, p.maxConnections)
	if err != nil {
		return nil, err
	}

	p.server = server

	err = p.provision(ctx)
	if err != nil {
		return server.Stop, err
	}

	return server.Stop, nil
}

// ErrUnknownUser is what DSN answers for a login the provider did not create.
var ErrUnknownUser = errors.New("the disposable database has no such login")

// DSN returns the connection URL of the migration login.
func (p *Provider) DSN(user string) (string, error) {
	if user != p.superuser {
		return "", werr.Wrapf(ErrUnknownUser, "%q", user)
	}

	dsn, err := url.Parse(p.server.AdminURL())
	if err != nil {
		return "", werr.Wrapf(err, "parse the server address")
	}

	dsn.User = url.UserPassword(p.superuser, p.password)

	return dsn.String(), nil
}

func (p *Provider) provision(ctx context.Context) (err error) {
	conn, err := pgx.Connect(ctx, p.server.AdminURL())
	if err != nil {
		return werr.Wrapf(err, "connect as the administrator")
	}

	defer func() { err = errors.Join(err, conn.Close(ctx)) }()

	// The NOLOGIN roles the migrations grant to.
	for _, role := range []string{"vks_signer_api", "vks_signer_signer"} {
		_, err = conn.Exec(ctx, "CREATE ROLE "+pgx.Identifier{role}.Sanitize()+" NOLOGIN")
		if err != nil {
			return werr.Wrapf(err, "create role %s", role)
		}
	}

	_, err = conn.Exec(ctx,
		"CREATE ROLE "+pgx.Identifier{p.superuser}.Sanitize()+" LOGIN SUPERUSER PASSWORD '"+p.password+"'")
	if err != nil {
		return werr.Wrapf(err, "create the migration login")
	}

	return nil
}
