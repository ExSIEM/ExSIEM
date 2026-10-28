# MSSP Business Guide
## Building a Profitable Cybersecurity Business with ExSIEM

This guide helps Managed Security Service Providers (MSSPs) leverage ExSIEM to build and scale a profitable cybersecurity business.

## Table of Contents

1. [Business Model Overview](#business-model-overview)
2. [Revenue Streams](#revenue-streams)
3. [Market Positioning](#market-positioning)
4. [Client Acquisition Strategy](#client-acquisition-strategy)
5. [Service Packages](#service-packages)
6. [Pricing Strategy](#pricing-strategy)
7. [Operational Efficiency](#operational-efficiency)
8. [Running a Multi-Level Estate](#running-a-multi-level-estate)
9. [Scaling Your Business](#scaling-your-business)
10. [Competitive Advantages](#competitive-advantages)
11. [Implementation Roadmap](#implementation-roadmap)

## Business Model Overview

### Core Value Proposition
ExSIEM enables MSSPs to deliver enterprise-grade threat intelligence services at SMB-friendly prices while maintaining high profit margins through automation and multi-tenant efficiency.

### Target Market
- **Primary**: Small to Medium Businesses (10-500 employees)
- **Secondary**: Mid-market enterprises (500-2,000 employees)
- **Tertiary**: Enterprise clients needing supplementary threat intelligence

### Competitive Landscape
- **Traditional SIEMs**: Expensive, complex, requiring extensive expertise
- **Enterprise Solutions**: High cost, designed for large organizations
- **Open Source Tools**: Require significant technical resources to maintain
- **ExSIEM Advantage**: Professional-grade capabilities with MSSP-optimized deployment

## Revenue Streams

### 1. Monthly Recurring Revenue (MRR)
**Core Threat Intelligence Service**
- **Starter Package**: $299/month per client (up to 25 endpoints)
- **Professional Package**: $599/month per client (up to 100 endpoints)
- **Enterprise Package**: $1,199/month per client (unlimited endpoints)

**Add-on Services**
- Advanced AI Analysis: $99/month per client
- Custom Report Generation: $49/month per client
- 24/7 Monitoring Dashboard: $149/month per client
- Incident Response Retainer: $299/month per client

### 2. Professional Services
**Implementation and Setup**
- Initial deployment: $2,500-$5,000 per client
- Custom integration development: $150-$250/hour
- Staff training and certification: $1,500/day

**Consulting Services**
- Security assessment and audit: $5,000-$15,000 per engagement
- Compliance reporting (SOX, HIPAA, PCI): $3,000-$8,000 per report
- Incident response services: $250-$400/hour

### 3. Co-Branding Opportunities
- License platform to other MSSPs: $10,000-$50,000/year
- Revenue sharing on client referrals: 10-20% commission
- Co-branded solutions for enterprise partners

Branding is **co-branding, not a full white-label**. Each tenant can put its own
logo, name and colours on its console (`/branding`) and add custom CSS, but a
small **"Powered by ExSIEM"** mark always stays at the foot of the sidebar — for
every user, on every page. Custom CSS that hides, covers or restyles it is not
applied. Sell it as "your brand, powered by ExSIEM", not as an unbranded product.

## Market Positioning

### Unique Selling Points (USPs)

**1. AI-Powered Threat Detection**
- "We provide Fortune 500-level threat intelligence at SMB prices"
- Automated analysis reducing false positives by 70%
- Real-time threat correlation across multiple data sources

**2. True Multi-Tenant Architecture**
- Complete data isolation between clients
- Scalable infrastructure reducing per-client costs
- Centralized management for MSSP efficiency

**3. Open Source Transparency**
- Build trust through code transparency
- Avoid vendor lock-in concerns
- Customizable to specific client needs

**4. MSSP-Native Design**
- Purpose-built for service provider operations
- Multi-client dashboards and reporting
- Automated billing and usage tracking

## Client Acquisition Strategy

### Digital Marketing
**Content Marketing**
- Weekly blog posts on threat intelligence topics
- White papers on cybersecurity trends
- Case studies demonstrating ROI

**Search Engine Optimization**
- Target keywords: "managed security services", "threat intelligence", "SIEM alternative"
- Local SEO for geographic markets
- Technical SEO for cybersecurity-related searches

**Social Media Presence**
- LinkedIn thought leadership content
- Twitter threat intelligence updates
- YouTube educational videos and demos

### Partnership Development
**Technology Partners**
- IT service providers and MSPs
- Cloud providers and hosting companies
- Cybersecurity vendors (complementary tools)

**Channel Partners**
- Regional IT consultants
- Industry-specific solution providers
- System integrators and VARs

### Direct Sales
**Target Prospects**
- Companies with 25+ employees in regulated industries
- Organizations experiencing security incidents
- Businesses with compliance requirements

**Sales Process**
1. Initial consultation and risk assessment
2. Technical demonstration with sample data
3. Pilot program (30-60 days)
4. Full implementation and onboarding

## Service Packages

### Starter Package ($299/month)
**Included Services:**
- Basic threat intelligence monitoring
- Weekly automated reports
- Email alerts for critical threats
- Standard business hours support

**Target Clients:**
- Small businesses (10-25 employees)
- Basic compliance requirements
- Limited IT resources

### Professional Package ($599/month)
**Included Services:**
- Advanced AI-powered analysis
- Real-time threat correlation
- Custom dashboard and reporting
- Priority support (4-hour response)
- Monthly security briefings

**Target Clients:**
- Growing businesses (25-100 employees)
- Moderate regulatory requirements
- Dedicated IT personnel

### Enterprise Package ($1,199/month)
**Included Services:**
- Full threat intelligence suite
- Custom integrations and workflows
- 24/7 monitoring and alerting
- Dedicated account management
- Quarterly security assessments

**Target Clients:**
- Larger organizations (100+ employees)
- Strict compliance requirements
- Complex IT environments

## Pricing Strategy

### Cost Structure Analysis
**Per-Client Monthly Costs:**
- Infrastructure (AWS/hosting): $25-$50
- Software licensing: $15-$30
- Support and management: $75-$150
- **Total Cost**: $115-$230 per client

**Gross Profit Margins:**
- Starter Package: 60-75% gross margin
- Professional Package: 70-80% gross margin
- Enterprise Package: 75-85% gross margin

### Pricing Psychology
**Value-Based Pricing:**
- Position against cost of data breach ($4.45M average)
- Emphasize ROI through reduced security incidents
- Compare to enterprise SIEM solutions ($100k+ annually)

**Competitive Pricing:**
- Undercut traditional SIEM solutions by 60-70%
- Premium pricing vs. basic monitoring tools
- Transparent, predictable monthly fees

## Operational Efficiency

### Automation Opportunities
**Client Onboarding:**
- Automated deployment scripts
- Self-service configuration portals
- Template-based setup processes

**Monitoring and Management:**
- Centralized multi-tenant dashboard
- A parent tenant over customer tenants, so the SOC works in every customer without per-user grants ([Running a Multi-Level Estate](#running-a-multi-level-estate))
- Automated threat correlation and analysis
- Self-healing infrastructure components

**Reporting and Communication:**
- Automated report generation and delivery
- API-driven customer dashboards
- Integrated ticketing and incident management

### Staffing Model
**Technical Team (per 100 clients):**
- 1 Senior Security Analyst
- 2 Junior Security Analysts
- 1 DevOps Engineer
- 0.5 Customer Success Manager

**Business Team:**
- Sales representatives
- Marketing specialists
- Administrative support

## Running a Multi-Level Estate

ExSIEM models an MSSP estate the way the operators who run one think about it: a **parent tenant** over **child tenants**, at
any depth. The top of the estate is usually your own SOC; below it you may have regional or reseller parents, and below those
the customer tenants. There is no limit on how deep the estate goes or how many children a parent has.

### What a parent can do today

- **Work in every tenant below it without per-user grants.** A user whose home tenant is a parent picks any descendant from the
  top-bar tenant switcher (each is listed with its path, e.g. *EMEA › Acme Ltd*). Nothing has to be granted user by user.
- **Keep their own role there — or be held to triage.** Each child's link to its parent has a **parent access** setting:
  - *manage* (the default) — the parent's users act with their own role: an administrator can change the child's settings,
    manage its users and author its detection rules; an analyst stays an analyst.
  - *triage* — the parent's users are at most **analysts** there: they can read, search and work alerts and cases, but not
    administer the tenant or change its detection content.

  The most restrictive link on the way down wins: if the link from your SOC to a reseller says *triage*, your SOC's users are
  analysts in every customer under that reseller, whatever the customers' own links say.
- **See the whole estate.** **Tenants → Tenant Overview** shows the estate as a graph (parents on the left, customer tenants on the
  right, edges styled by each link's switches, a legend with counts) and as a table. Selecting a tenant shows its parent, its
  children and its link. Large estates open folded to their top levels and can be searched.

### What a child sees

Nothing of its parent. A child tenant's users cannot switch into the parent or into sibling tenants, and nothing the hierarchy
adds — the overview, the tenant switcher, its own audit log — shows them the parent's name, its id, or the settings of their own
link (which describe what the parent may do to them). A child can never change its own link. When one of your SOC staff works
inside a customer tenant, the customer's audit trail records that person by name, as it would anyone who acts there — that is
accountability, and it is deliberate.

### Who arranges the estate

- **Placing a tenant under a parent, moving it, or making it top-level again** is a superadmin decision: moving a customer
  between resellers is an estate decision, not a tenant one.
- **A link's switches** can be changed by a superadmin, or by an administrator of a tenant above the child **who manages it**.
  Setting a link to *triage* therefore hands it back to the superadmin: nobody held to triage can loosen it.
- A parent that still has children cannot be deleted; move or detach the children first. Every change is recorded in the
  security audit log with its before and after.

### What propagates today: detection rules, suppression rules, saved searches, playbooks and parsers

Write it once, in the parent, and every customer below runs it — without a copy to re-create or keep in step. Five kinds
of content follow one model: a switch on the item (**Applies to child tenants**), in force for every customer below whose
link has **policy propagation from parent** on, locked for the customer and hidden from it unless the link says
otherwise, and an opt-out only where you allow it per item (**Children may disable it**). Detection rules in full first;
the other four differ only in what "in force" means for them.

- In the rule editor (SIEM → Correlation Rules), switch on **Applies to child tenants**. The engine then evaluates that one rule
  for every event of every tenant below yours whose link has **policy propagation from parent** on (a link with it off cuts
  everything below it — a reseller you do not propagate to keeps its own customers out of it too). The alert lands in the
  customer's tenant, named after the rule, and your SOC works it there as usual. Edit the rule and every customer follows at
  the engine's next refresh, within two minutes. The rule's stats in your tenant add up the hits across every customer it
  reaches.
- Inherited rules are **locked** for the customer — they cannot edit, delete, disable or snooze them — and **hidden** by default:
  evaluated and counted in the customer's rule totals and MITRE coverage, named on its alerts, but listed nowhere. Switch on
  **parent visible to child** on the link(s) down to a customer and its administrators see the inherited rules in their rule
  list, read-only, marked *Inherited from &lt;your tenant's name&gt;*. The name is the only thing about you a customer's
  console ever shows; never your tenant id, never your staff.
- A customer may switch an inherited rule off for itself only when you allow it per rule (**Children may disable it**). Each
  opt-out is recorded with who and why, you see it on the rule and in the Tenant Overview, and withdrawing the allowance puts
  the rule back in force everywhere. The Tenant Overview shows, per tenant and per kind, how many items it propagates,
  inherits and opted out of.
- **Alert suppression rules** (SIEM → Suppression Rules): a suppression you mark as applying to child tenants silences the
  matching alerts in every customer it reaches, at once — a customer's effective suppression set is its own rules plus the
  inherited ones, minus the opt-outs you allow. The hit counter stays on your row and adds up the whole estate; a customer
  that may see the rule sees it read-only, with no hit count.
- **SOAR playbooks** (SOAR → Playbooks): a playbook you mark as applying to child tenants is matched by the customer's own
  alerts and offenses and **runs in the customer's tenant** — the run is recorded there, and every step resolves its
  connectors (firewall, EDR, ticketing, notification channels, cases) from the customer's own integrations, never yours. A
  step that needs a connector the customer does not have fails the way a missing connector fails today, logged against the
  customer; your playbook's run counters add it up across the estate. Cooldown, the concurrency cap and the per-entity dedup
  are applied per tenant the playbook runs in, so one customer's run never holds another in cooldown. A customer that may see
  the playbook may also run it by hand, in its own tenant; a scheduled playbook still runs only in yours. A platform playbook
  (no tenant) is a different thing and is unchanged.
- **Custom parsers** (Log Sources → Custom Parsers): a parser you mark as applying to child tenants parses the customer's
  events, compiled once and referenced from each customer's parser set; its match counter stays on your row, and the
  customer's parser stats count it ("inherited") even while the links keep it hidden. A platform-global parser is unchanged.
- **Saved searches** (Saved Searches): a search you mark as applying to child tenants is listed in the customer's Saved
  Searches and Log Search (where the link lets it see it) and runs there on demand, over the customer's own events, with
  nothing written back. Its schedule, its alerting and its result cache stay with your tenant: a scheduled, alerting search
  does not fire alerts in your customers — a per-customer schedule needs per-customer run state the table does not hold, so
  what propagates is the search definition.
- **Agent policies** are not a tenant-level object: an agent's configuration is its agent group's template under the
  agent's own overrides, and groups belong to one tenant. There is nothing to propagate, and the Tenant Overview says so.

### What aggregates today: the detection queue

Work every customer's detections from one queue without switching tenant by tenant:

- Your SOC staff, in your own tenant, click **This tenant + N aggregated** in the top bar (it appears only when at least one
  tenant aggregates to yours). The offense queue, its counts, the SIEM alert list, the case queue, the dashboard numbers and
  risk light, the SOC overview and Log Search then cover your tenant **plus every customer below it whose link has
  *detection aggregation to parent* on at every hop** — a reseller whose link is off keeps its own customers out of your
  queue too. Every row names its tenant; a tenant filter narrows any list to one customer; Log Search runs one query across
  the set as a sweep (within the deployment's per-sweep limit, in chunks past it, with "search the remaining" to finish).
- Acting on a customer's row — assign, close, resolve, comment, acknowledge — is allowed by that customer's link: your own
  role under *manage*, view-and-triage under *triage* (an admin-only action there, such as deleting, is refused). The action
  lands in the customer's tenant, where their own analysts see it as usual; creating something new while the aggregated view
  is on still lands in your tenant.
- The customer notices nothing: their console shows their own data only, never yours. Switching a link's aggregation off takes
  that customer (and everything below it) out of your queue on the next request. The Tenant Overview shows, per customer,
  whether it aggregates and how many open offenses you currently see from it.
- Not in the aggregated view: the live event streams (the Live Logs and threat map follow one tenant), web-push alerting
  recipients and scheduled reports — each is still per tenant.

### What arrives next

- Per-customer scheduling and alerting of an inherited saved search, and scheduled runs of an inherited playbook in the
  customer's tenant: both need per-customer run state the tables do not hold today, so they stay with the owner for now.

### Setting up an estate

1. As a superadmin, create the tenants (**Tenants → Add Tenant**).
2. Open **Tenants → Tenant Overview**, select a tenant, and choose its parent under *Parent tenant*. Repeat for each tenant.
3. For any customer whose contract gives your SOC view-and-triage only, set its link's *parent access* to *triage*.
4. Give your SOC staff accounts in the parent tenant. They see every customer below it in their tenant switcher.

Use **tenant grants** (Users → Tenant Access) for the exceptions the tree does not express — a named analyst who needs view
access to one tenant outside their part of the estate. A grant is always view and triage only.

## Scaling Your Business

### Growth Phases

**Phase 1: Foundation (0-50 clients)**
- Establish core service delivery
- Build initial team and processes
- Develop marketing materials and sales process
- Target: $50,000-$150,000 MRR

**Phase 2: Expansion (50-200 clients)**
- Automate routine operations
- Expand service offerings
- Build partner channel
- Target: $150,000-$600,000 MRR

**Phase 3: Scale (200+ clients)**
- Geographic expansion
- Enterprise client acquisition
- Strategic partnerships and acquisitions
- Target: $600,000+ MRR

### Key Performance Indicators (KPIs)
**Financial Metrics:**
- Monthly Recurring Revenue (MRR)
- Customer Acquisition Cost (CAC)
- Customer Lifetime Value (CLV)
- Gross profit margin per client

**Operational Metrics:**
- Client churn rate
- Time to onboard new clients
- Support ticket resolution time
- System uptime and reliability

**Growth Metrics:**
- New client acquisition rate
- Revenue per client growth
- Market share in target segments
- Brand awareness and recognition

## Competitive Advantages

### Technology Advantages
**Open Source Foundation:**
- No vendor lock-in for clients
- Transparent security practices
- Community-driven improvements
- Cost advantages over proprietary solutions

**AI-Powered Analysis:**
- Advanced threat correlation capabilities
- Reduced false positive rates
- Faster threat identification and response
- Continuous learning and improvement

**Multi-Tenant Architecture:**
- True data isolation and security
- Scalable infrastructure design
- Cost-effective service delivery
- Centralized management capabilities

### Business Model Advantages
**MSSP-Native Design:**
- Built specifically for service providers
- Multi-client management capabilities
- Automated billing and reporting
- Co-branding opportunities (tenant logo, name and colours; the "Powered by ExSIEM" mark stays)

**Flexible Deployment:**
- On-premises, cloud, or hybrid options
- Docker containerization for easy deployment
- Ubuntu compatibility for cost-effective hosting
- Scalable from SMB to enterprise

## Implementation Roadmap

### Month 1-2: Foundation Setup
**Technical Infrastructure:**
- Deploy ExSIEM platform
- Configure multi-tenant environment
- Set up monitoring and alerting systems
- Establish backup and disaster recovery

**Business Preparation:**
- Develop service packages and pricing
- Create marketing materials and website
- Establish legal and contract templates
- Set up billing and customer management systems

### Month 3-4: Market Entry
**Initial Client Acquisition:**
- Launch digital marketing campaigns
- Begin direct sales outreach
- Develop partnership relationships
- Offer pilot programs to prospects

**Service Delivery:**
- Onboard first 5-10 clients
- Refine service delivery processes
- Establish support procedures
- Collect client feedback and testimonials

### Month 5-6: Growth and Optimization
**Scale Operations:**
- Hire additional staff as needed
- Automate routine processes
- Expand service offerings
- Develop advanced analytics capabilities

**Market Expansion:**
- Target new customer segments
- Expand geographic coverage
- Build strategic partnerships
- Develop channel partner program

### Month 7-12: Sustainable Growth
**Business Maturation:**
- Achieve 50+ active clients
- Establish predictable revenue streams
- Build strong brand recognition
- Develop thought leadership presence

**Future Planning:**
- Plan geographic expansion
- Consider acquisition opportunities
- Develop advanced service offerings
- Build long-term strategic partnerships

## Success Metrics and Milestones

### 6-Month Goals
- 25 active clients
- $75,000 MRR
- 85% client satisfaction rate
- 95% system uptime

### 12-Month Goals
- 75 active clients
- $225,000 MRR
- 10% market share in target region
- Break-even on operations

### 18-Month Goals
- 150 active clients
- $450,000 MRR
- Geographic expansion to 2-3 markets
- $5M company valuation

## Conclusion

ExSIEM provides MSSPs with a powerful platform to build a profitable cybersecurity business. By combining enterprise-grade capabilities with MSSP-optimized deployment, service providers can deliver exceptional value to clients while maintaining healthy profit margins.

The key to success lies in:
1. **Focusing on automation** to maximize operational efficiency
2. **Building strong client relationships** through superior service delivery
3. **Continuously investing in technology** to maintain competitive advantages
4. **Developing strategic partnerships** to accelerate growth
5. **Maintaining high service quality** to minimize churn and maximize referrals

With proper execution, MSSPs can build multi-million dollar businesses while making cybersecurity accessible to organizations of all sizes.