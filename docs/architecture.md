# Architecture

The current system is a multi-tenant control-plane foundation with a customer-side, outbound-only PostgreSQL connector. See [the complete architecture and phased scope](architecture/overview.md) and [the data-flow design](architecture/data-flow.md).

The Phase C connector reads PostgreSQL pgaudit text, CSV, or JSON audit logs from an explicitly configured read-only local mount. It does not connect to a PostgreSQL server. No other database type is claimed as supported. Query execution and enforcement are disabled.
