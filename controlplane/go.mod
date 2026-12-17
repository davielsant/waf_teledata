module github.com/davielsant/waf_teledata/controlplane

go 1.26.0

require (
	github.com/davielsant/waf_teledata/dataplane v0.0.0
	github.com/goccy/go-yaml v1.19.2
	github.com/jackc/pgx/v5 v5.11.0
	golang.org/x/crypto v0.60.0
)

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.2 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

// The data-plane packages (bundle, sitecfg, publish) live in the same repository.
replace github.com/davielsant/waf_teledata/dataplane => ../dataplane
