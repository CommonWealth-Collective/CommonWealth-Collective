# Architecture map · CommonWealth Collective

**Legend:** teal = provisioned in the isolated test/shared environment; violet = code checked in, integration not proven; amber = production target or launch gate. Solid arrows show intended service calls; dotted arrows indicate pending deployment/integration. This map is a topology and source-code guide, not a live health monitor.

The graphic in the [README](../README.md) is generated from [system-map.dot](diagrams/system-map.dot) with Graphviz: `dot -Tsvg docs/diagrams/system-map.dot -o docs/diagrams/system-map.svg`. The Mermaid diagrams below are editable directly in Markdown.

## Deployed regional preview — request and trust boundaries

The December 29, 2026 migration verified the canonical .org and legacy .website HTTPS hosts on the same isolated test runtime, preserving the existing regional Aurora, Cognito and private origin. This is the verified topology, not the proposed multi-region deployment or a current health report.

```mermaid
flowchart LR
    visitor["Public browser<br/>.org / legacy .website"]:::person
    edge["Route 53 + CloudFront<br/>TLS, no-index"]:::live
    alb["Private ALB<br/>HTTPS VPC origin"]:::live
    public["Fargate task<br/>Nginx + public API sidecar"]:::live
    identity["Cognito<br/>SRP + TOTP, access JWT"]:::live
    admin["Authorized operator<br/>private SSM tunnel"]:::person
    console["Private EC2<br/>Nginx + admin API"]:::live
    database[("Regional Aurora<br/>IAM + TLS + RLS")]:::live
    media[("Separate private S3<br/>versioned test media")]:::live
    visitor --> edge --> alb --> public
    visitor -->|Authenticate| identity
    public -->|Verified JWT, transaction-local identity| database
    admin -->|Loopback HTTPS only| console
    console -->|Verified JWT, role policy| database
    console --> identity
    public --> identity
    public -->|Owner-authorized version grant| media
    classDef person fill:#eeeae0,stroke:#675f52,color:#11110f,stroke-width:2px
    classDef live fill:#ccefe8,stroke:#087f75,color:#12352f,stroke-width:2px
```

The public route set cannot reach the private administrative API; browser-supplied authorization and database transaction identity are distinct boundaries. The local private admin tunnel, shared test identity pool and regional test database have not been replaced by the canonical domain migration.

## Canonical mail forwarding — verified v7 flow

The .org receipt-rule path archives original content privately before attempting delivery. The December 29 integration test confirmed two SES deliveries after the v7 correction; this is not a guarantee of future inbox placement. The legacy receipt rule and archive remain separate. See the [mail forwarding runbook](../infra/aws/mail-forwarding/README.md) for exact constraints, retry behavior, safety notices and deployment evidence.

```mermaid
flowchart TD
    sender["SMTP sender<br/>.org envelope recipient"]:::person
    receipt["SES receipt rule<br/>TLS + spam/virus scan"]:::live
    original[("Private versioned S3<br/>original RFC822 bytes")]:::live
    ingest["Metadata-only ingest Lambda<br/>actual envelope recipients"]:::live
    fifo["Encrypted SQS FIFO<br/>single worker group"]:::live
    worker["Worker<br/>bounded preview + exact original.eml"]:::live
    outbound["SESv2 Simple<br/>fixed sender and fixed authorized inbox"]:::live
    accepted[("DynamoDB<br/>post-acceptance marker")]:::live
    metrics["Delivery / bounce / delay metrics"]:::live
    dlq["Encrypted DLQ + alarms"]:::warn
    sender --> receipt --> original
    receipt --> ingest --> fifo --> worker
    original -->|Exact archived object| worker
    worker --> outbound --> accepted
    outbound --> metrics
    fifo -.->|retry exhausted| dlq
    worker -.->|failure returns batch retry| fifo
    classDef person fill:#eeeae0,stroke:#675f52,color:#11110f,stroke-width:2px
    classDef live fill:#ccefe8,stroke:#087f75,color:#12352f,stroke-width:2px
    classDef warn fill:#fff0c7,stroke:#b16d13,color:#4a3011,stroke-width:2px
```

## Regional outstations — intended production topology

There is one database writer, not three independent sources of truth. Regional applications run behind regional ALBs and WAF; private administration stays on a dedicated EC2 host in the primary region. Global replication is asynchronous; a regional failover requires an authorized database promotion and a tested application recovery procedure.

```mermaid
flowchart TB
    users["VOLUNTEERS & PUBLIC<br/>Web browsers"]:::person
    dns["ROUTE 53<br/>Latency / health-based routing"]:::live
    login["COGNITO<br/>TOTP MFA · JWT"]:::live
    users -->|DNS lookup| dns
    users -->|Authenticate| login

    subgraph West["US-WEST-2 · OREGON | PRIMARY"]
        direction TB
        wa["WAF + ALB"]:::target
        wf["ECS Fargate · Nginx + Fastify<br/>AZ A / AZ B · autoscaling"]:::target
        writer[("Aurora PostgreSQL<br/>writer + second-AZ reader")]:::target
        wa --> wf
        wf -->|IAM + TLS| writer
        internal["Private admin EC2<br/>Nginx + admin SPA + API"]:::code
        internal -->|IAM + TLS| writer
    end

    subgraph Virginia["US-EAST-1 · N. VIRGINIA | SECONDARY"]
        direction TB
        va["WAF + ALB"]:::target
        vf["ECS Fargate<br/>AZ A / AZ B · autoscaling"]:::target
        vdb[("Aurora global secondary<br/>cross-AZ readers")]:::target
        va --> vf
    end

    subgraph Ohio["US-EAST-2 · OHIO | SECONDARY"]
        direction TB
        oa["WAF + ALB"]:::target
        of["ECS Fargate<br/>AZ A / AZ B · autoscaling"]:::target
        odb[("Aurora global secondary<br/>cross-AZ readers")]:::target
        oa --> of
    end

    dns -.-> wa
    dns -.-> va
    dns -.-> oa
    vf -.->|Global writer endpoint| writer
    of -.->|Global writer endpoint| writer
    writer -.->|Async replication| vdb
    writer -.->|Async replication| odb

    directors["BOARD / MANAGER<br/>Read-only / authorized operations"]:::person
    vpn["VPN or AWS Systems Manager<br/>Private network access"]:::target
    directors --> vpn
    vpn -.-> internal

    ecr["ECR<br/>Scanned immutable images"]:::live
    ecr -.->|Replicate into three regions| wf
    ecr -.-> vf
    ecr -.-> of
    backups["AWS Backup · twice daily<br/>Independent vault/account"]:::target
    archive[("Encrypted S3 archive<br/>Glacier after 30d · 5y retention")]:::target
    writer -.-> backups
    backups -.-> archive

    audit["CloudTrail · secure audit S3<br/>Route 53 query logs · KMS"]:::live
    dns -->|Query logs| audit
    wf -.->|Deployment control plane| audit
    classDef person fill:#f3eee8,stroke:#695d57,color:#211a16,stroke-width:2px
    classDef live fill:#ccefe8,stroke:#087f75,color:#12352f,stroke-width:2px
    classDef code fill:#e8e0ff,stroke:#7357b2,color:#30214f,stroke-width:2px
    classDef target fill:#fff0c7,stroke:#b16d13,color:#4a3011,stroke-width:2px
```

The teal Route 53, Cognito and ECR boxes identify resources that exist for the shared or test setup; **their production routing, production pool and cross-region replication remain pending**. The production Aurora Global Database and regional services have not been provisioned. The deployed isolated Aurora test database is a different database. On December 24, 2026, the preview passed 16/16 public HTTPS checks. The custom domain serves synthetic data. The preview uses HTTPS to the private ALB and from the ALB to ECS, with a scaling range of two to six tasks. The private admin server is accessible through SSM.

The production network template includes direct peering between the eastern regions for application-to-database traffic and replies. Before a regional switchover, test connectivity from every surviving API region to the prospective writer.

## Source and request-path map

```mermaid
flowchart TB
    subgraph Public["PUBLIC APPLICATION"]
        direction TB
        web["src/<br/>App · About · People · Calendar<br/>Account · VolunteerWorkspace · PublicUpdates"]:::code
        apiClient["src/lib/<br/>Cognito session + same-origin API client"]:::code
        web --> apiClient
    end
    subgraph Private["PRIVATE ADMIN APPLICATION"]
        direction TB
        admin["apps/admin/src/<br/>Dashboard · hours review · tickets<br/>member management"]:::code
        adminauth["Independent admin client<br/>Cognito access token"]:::code
        admin --> adminauth
    end
    nginx["infra/nginx/<br/>Separate public & private deployments"]:::code
    apiClient -->|Public API only| nginx
    adminauth -->|Private route only| nginx
    subgraph Core["FASTIFY API · apps/api/src/"]
        direction TB
        server["server.ts<br/>Routing · public vs private surface"]:::code
        auth["auth.ts + security.ts<br/>JWT validation · authorization"]:::code
        community["community.ts<br/>Profiles · activity · discussion · organization"]:::code
        db["db.ts + db-config.ts<br/>IAM token · role context · writer discovery"]:::code
        server --> auth
        auth --> community
        community --> db
    end
    nginx --> server
    cognito["Cognito · SRP + MFA<br/>No DB credentials in browser"]:::live
    auth -->|Verify access JWT| cognito
    schema[("database/aurora/<br/>Schema · migrations · RLS<br/>Audit · qualifying-hour ledger")]:::code
    db -->|IAM-authenticated PostgreSQL| schema
    tests["test/ · apps/*/test/<br/>database/aurora/tests/<br/>authorization & regression tests"]:::code
    tests -.-> server
    tests -.-> schema
    classDef live fill:#ccefe8,stroke:#087f75,color:#12352f,stroke-width:2px
    classDef code fill:#e8e0ff,stroke:#7357b2,color:#30214f,stroke-width:2px
    classDef target fill:#fff0c7,stroke:#b16d13,color:#4a3011,stroke-width:2px
```

## Build, provision and release map

```mermaid
flowchart TD
    source["GitHub repository · main"]:::code
    checks[".github/workflows/<br/>Unit tests · coverage · CodeQL · secret scan<br/>Terraform validate · cfn-lint · cfn-guard"]:::code
    source --> checks
    build["infra/aws/application-test/<br/>CodeBuild · Dockerfile.web · apps/api/Dockerfile"]:::code
    checks --> build
    ecr["ECR<br/>Immutable digest · completed image scan"]:::live
    build --> ecr
    gate["check_release.py<br/>Image + CloudFront policy gates"]:::code
    ecr --> gate
    test["runtime.json<br/>Deployed private ECS, ALB, CloudFront VPC origin"]:::live
    gate -->|Only after approval| test
    smoke["smoke_preview.py<br/>16/16 HTTPS and isolation checks passed"]:::live
    test --> smoke
    foundation["aurora-test/ · application-test/foundation.json<br/>Isolated Aurora + Cognito + build stack"]:::live
    foundation --> test
    audit["audit/<br/>Multi-region trail · KMS · S3 · DNS log destination"]:::live
    prod["network/ · aurora-global/ · compute/<br/>admin-host/ · production release gates"]:::target
    smoke -.->|Production readiness review| prod
    classDef live fill:#ccefe8,stroke:#087f75,color:#12352f,stroke-width:2px
    classDef code fill:#e8e0ff,stroke:#7357b2,color:#30214f,stroke-width:2px
    classDef target fill:#fff0c7,stroke:#b16d13,color:#4a3011,stroke-width:2px
```

## Source directory guide

| Path | Ownership / responsibility |
|---|---|
| [src/](../src/) | Public React SPA, volunteer workspace and public informational pages |
| [apps/api/](../apps/api/) | Fastify HTTP API, Cognito JWT verification, database transactions and RLS identity |
| [apps/admin/](../apps/admin/) | Separate private administrative client |
| [database/aurora/](../database/aurora/) | PostgreSQL schema, permissions, append-only ledgers and governance tests |
| [infra/nginx/](../infra/nginx/) | Separate public/container and private-admin reverse-proxy policy |
| [infra/aws/application-test/](../infra/aws/application-test/) | Test image build, test network/runtime and release/smoke gates |
| [infra/aws/aurora-test/](../infra/aws/aurora-test/) | Isolated Aurora test cluster |
| [infra/aws/backup/](../infra/aws/backup/) | Native snapshot plan, independent archive bucket, scheduled private logical-dump worker; deployment pending |
| [infra/aws/audit/](../infra/aws/audit/) | Shared control-plane audit and independent canonical DNS log destination |
| [infra/aws/mail-forwarding/](../infra/aws/mail-forwarding/) | Isolated canonical catch-all, exact archive, FIFO retry and fixed-recipient delivery |
| [infra/aws/network/](../infra/aws/network/) | Production regional VPC, subnet, route, security-group and endpoint foundation |
| [infra/aws/aurora-global/](../infra/aws/aurora-global/) | Aurora Global Database, Cognito and regional workload IAM |
| [infra/aws/compute/](../infra/aws/compute/) | Regional ECS/ECR foundation; production services and autoscaling still need wiring |
| [infra/aws/admin-host/](../infra/aws/admin-host/) | Dedicated private EC2 administration host |
| [scripts/](../scripts/) | Packaging the private admin release |
| [.github/workflows/](../.github/workflows/) | CI, security scans and infrastructure validation |

## Operational boundaries

- Public web requests can reach only the public API. The private admin client and administrative routes must never be published through the public distribution.
- Cognito handles login and authenticator-app MFA. Volunteers are known by self-reported names; no independent legal identity proofing is performed. Membership and role assignment remain separate.
- Qualifying hours and monthly certifications require a verified, audited record. The real authorized founder signature, consent and operational issuance workflow remain launch gates.
- The production topology requires TLS on every hop, approved WAF rules, autoscaling, multi-region failover, independent backup restoration and post-quantum crypto-agility validation. No claim of end-to-end post-quantum protection is made.
- These diagrams intentionally omit account-specific resource identifiers, IP addresses, credentials, volunteer data and private endpoints.
