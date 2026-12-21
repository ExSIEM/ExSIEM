/**
 * Words of a plain-English search that are never what it looks for: the
 * grammar of asking, filler, generic nouns for "things in a log", and verbs
 * that report a change in words no log uses ("sudoers modified" is logged as
 * "sudoers changed", "edited", a file write...), and nouns that describe what
 * a tool does rather than text it logs ("ngrok tunnels": ngrok's command line
 * says `ngrok tcp 3389`). The plain verb stays a
 * keyword: `vssadmin delete shadows` and `net user /add` are what is typed.
 * See nlResidualWords.ts.
 */
const NOT_A_KEYWORD = new Set(`
a an the and or not no nor but if then than so as at by for from in into onto on of off to with without within via per
is are was were be been being am do does did done has have had having will would can could should shall may might must
i me my we us our you your it its they them their this that these those there here where when which who whom whose what why how
please show give get find search look looking grep hunt list display return pull fetch see check tell want need let help
any all every each some anything something everything nothing anyone someone everyone more most less least other else
only just also even still about around regarding concerning involving related relating mention mentioning mentions
contain contains containing contained include includes including match matches matching named called labeled labelled tagged
payload payloads body string text word words keyword keywords value values phrase term terms literal
event events log logs logged entry entries record records line lines message messages activity activities
attempt attempts try tries job jobs task tasks request requests query queries lookup lookups command commands execution executions
connection connections session sessions traffic hit hits result results detection detections alert alerts
changes accesses usage use used using run runs running ran execute executed executing launch launched launching
happen happened happening occur occurred seen saw observed found show shown appear appeared
created creating creation modified modifying modification edited updated
enabled enabling disabled disabling turned stopped started
added adding removed removing deleted deletion made opened closed
flushed cleared installed installing
new old recent latest first last today yesterday now ago since until before after during between
day days hour hours minute minutes week weeks month months year years time times
user users username host hosts hostname server servers machine machines device devices endpoint endpoints
ip ips address addresses agent agents field fields type code codes id ids number name names
file files process processes thing things stuff item items data info information
suspicious weird odd strange unusual interesting bad malicious possible potential likely
large small big huge tiny long short same different similar business hours morning afternoon evening night weekend
spawn spawned spawning spawns access accessed accessing succeed succeeded succeeds succeeding
upload uploads uploaded uploading download downloads downloaded downloading transfer transfers transferred
network networks source sources talk talks talking talked travel encoded install installs
tunnel tunnels tunneling tunnelling dump dumps dumping attachment attachments abuse abusing
persistence movement exploitation beacon beacons beaconing
spike spikes spiking surge surges burst bursts hitting sent send sends sending received receive receives receiving
plug plugs plugged plugging unplugged ticket tickets repo repos repository repositories
piped piping edit edits editing call calls response responses reply replies page pages
child children app apps laptop laptops workstation workstations desktop desktops collection collections
filter filters filtering externally internally longer shorter greater fewer higher lower above below over under
against across toward towards through targeting targeted strings indicator indicators sign signs evidence
trace traces attack attacks attacker attackers reports copy copies copied renamed renaming
isn't aren't wasn't weren't don't doesn't didn't haven't hasn't hadn't won't wouldn't can't cannot couldn't shouldn't
`.trim().split(/\s+/));

/** Whether a left-over word could be what the search is for. */
export function keywordDocumentWord(w: string): boolean {
  const lower = w.toLowerCase();
  if (NOT_A_KEYWORD.has(lower)) return false;
  // "numbers", "strings": the plural of a word that is not a keyword is not one either.
  if (/s$/.test(lower) && (NOT_A_KEYWORD.has(lower.slice(0, -1)) || (/es$/.test(lower) && NOT_A_KEYWORD.has(lower.slice(0, -2))))) return false;
  if (/^\d{1,2}$/.test(w)) return false;            // "top 10", "last 3"
  if (/^[a-z]$/i.test(w)) return false;
  if (/^non-[a-z]+$/i.test(w)) return false;         // "non-admins": who is NOT something, which no log spells
  if (/^\d{1,2}(?::\d{2})?\s*(?:am|pm)$/i.test(w)) return false;   // "2am": a clock time, which the engine cannot filter on
  if (!/[a-z0-9]/i.test(w)) return false;
  return w.length >= 3 || /\d/.test(w);
}

/**
 * Nouns that name the kind of record asked for ("kernel panic messages",
 * "log4j jndi lookups"): a question ending in one is prose, not keywords
 * typed as keywords.
 */
const RECORD_NOUN = /^(?:events?|logs?|entr(?:y|ies)|records?|lines?|messages?|activit(?:y|ies)|attempts?|jobs?|tasks?|requests?|quer(?:y|ies)|lookups?|commands?|executions?|sessions?|traffic|hits?|results?|detections?|alerts?|changes?|accesses|usage)$/i;
export function isRecordNoun(w: string): boolean { return RECORD_NOUN.test(w); }

