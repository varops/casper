//! Chat commands for messaging rooms. Matrix clients keep typed `/` for their
//! own commands, so `!name` is the form that always reaches Casper; `/name`
//! is accepted when a client passes it through. Only known names are
//! commands — `!wow` stays ordinary chat text.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomCommand {
    Help,
    /// `!new [title]` / `!reset`: a fresh conversation for this room,
    /// titled when a title is given.
    New(Option<String>),
    Status,
    /// `!model` lists models to pick from; `!model <target> [--provider P]
    /// [--global] [--reasoning LEVEL]` switches this room (the words after
    /// the name, as typed).
    Model(Option<String>),
    /// `!fast [on|off]`: priority processing for this room.
    Fast(Option<String>),
    Undo,
    Retry,
    /// `!stop` / `!cancel`: stop the running turn (handled before the queue).
    Stop,
    /// `!approve` / `!deny`: answer the waiting approval (before the queue).
    Approve(bool),
    /// `!deny <reason>`: refuse, and tell the model why (or what to do
    /// instead), like the full-screen chat's deny-with-instruction.
    Deny(String),
    /// `!approve session`: allow, and stop asking for it this session.
    ApproveSession,
    /// `!approve always`: allow, and save the rule the prompt offered.
    ApproveAlways,
    Usage,
    Whoami,
    /// `!proposals`: skill proposals waiting for a decision.
    Proposals,
    /// `!accept <id>` / `!reject <id>`: decide on a skill proposal.
    Accept(String),
    Reject(String),
    /// `!rollback` lists automatic checkpoints; `!rollback <n|id>` restores
    /// one (asking for approval like any write).
    Rollback(Option<String>),
    /// `!cron` lists this chat's scheduled jobs; `!cron run|pause|resume|
    /// remove <id>` acts on one.
    Cron(Vec<String>),
    /// `!kanban` shows the board; `!kanban <board>` another board,
    /// `!kanban #<n>` one card; `!kanban add|move|assign|comment|link|show|
    /// archive|next|boards|watch|unwatch|watching …` (the whole line after
    /// the name) acts on it. Handled as it arrives, also during a turn.
    Kanban(Option<String>),
    /// `!compress [focus]`: summarise the older part of the conversation
    /// now; the focus says what the summary must keep.
    Compress(Option<String>),
    /// `!refine [focus]`: run the memory and skill reviews for this
    /// conversation now (looking for `focus` first, when given), and say
    /// what they did.
    Refine(Option<String>),
    /// `!title` shows this conversation's title, `!title <text>` sets it.
    Title(Option<String>),
    /// `!topic [name]`: open a new topic (a thread) in this chat, a
    /// conversation of its own.
    Topic(Option<String>),
    /// `!save [md|json|html]`: this conversation as a file, sent here.
    Save(Option<String>),
    /// `!sessions [all | search <text>]`: this chat's conversations,
    /// numbered (the latest, all of them, or those matching the text).
    Sessions(Option<String>),
    /// `!resume <n|id|title>` switches this chat to one of its earlier
    /// conversations; alone it lists them.
    Resume(Option<String>),
    /// `!branch [title]`: copy this conversation so far into a new one and
    /// continue there.
    Branch(Option<String>),
    /// `!rewind [n]`: remove the last n exchanges.
    Rewind(usize),
    /// `!insights [days]`: usage over the last `days` (default 30), short.
    Insights(Option<u32>),
    /// `!queue`: the messages waiting for the running turn to end.
    QueueList,
    /// `!queue clear`: drop them.
    QueueClear,
    /// `!queue <text>`: a message for after the running turn.
    QueueAdd(String),
    /// `!steer <text>`: add to the running turn after its next tool result.
    Steer(String),
    /// `!btw <question>`: a side question; the running turn goes on.
    Btw(String),
    /// `!bg [prompt | stop <n>]`: a prompt run as a background session;
    /// alone, the list.
    Bg(String),
    /// `!approvals [ask|auto|smart|never] [save]`: the approval mode of this
    /// conversation.
    Approvals(String),
    /// `!goal [text | status | pause | resume | clear]`: a standing goal.
    Goal(String),
    /// `!memory [user | pending | approve <id> | reject <id>]`: what Casper
    /// remembers, and memory changes waiting for approval.
    Memory(String),
    /// `!agents [id | stop <id> | steer <id> <text>]`: the helpers and
    /// background processes of this conversation.
    Agents(String),
    /// `!verbose`: cycle how much tool activity this room sees (off, new,
    /// all, verbose).
    Verbose,
    /// `!sethome`: make this chat the platform's home channel (admins).
    SetHome,
    /// `!mention [on|off|default]`: whether I answer only when mentioned in
    /// this room; alone it says how it is.
    Mention(Option<String>),
    /// `!learn <url|path|text> [what you want from it]`: a skill proposal
    /// from a source.
    Learn(String),
    /// `!review [focus]`: an independent reviewer checks the recent work and
    /// reports back here.
    Review(Option<String>),
    /// `!curator [status|run]`: the skill lifecycle's state, or a run now
    /// (admins).
    Curator(String),
    /// `!bundle [name] [prompt]`: load a bundle of skills for this message;
    /// alone, the bundles.
    Bundle(String),
    /// `!context`: what fills the context window, part by part.
    Context,
    /// `!diff [--stat] [path…]`: the workspace's git changes since this
    /// conversation started.
    Diff(Option<String>),
    /// `!init [notes]`: write or refresh AGENTS.md from the repository (the
    /// write asks like any write).
    Init(Option<String>),
    /// `!plan <task>`: a plan only, with read-only tools; `!plan go`
    /// carries out the plan just written.
    Plan(String),
    /// `!heartbeat [every <interval> [prompt] | status | pause | resume |
    /// clear]`: a check-in turn when the conversation is idle that long.
    Heartbeat(String),
    /// `!loop [<interval> <prompt> [--times n] | status | pause | resume |
    /// stop]`: repeat a prompt in this conversation.
    Loop(String),
    /// `!busy [interrupt|queue|steer]`: what a message typed while I work
    /// does in this conversation; alone it says how it is.
    Busy(Option<String>),
    /// `!footer [on|off]`: a last line under my replies here (model, tokens,
    /// time, cost); alone it says how it is.
    Footer(Option<bool>),
    /// `!reload-skills`: this conversation sees the skills as they are now
    /// (new, changed, removed), without starting over.
    ReloadSkills,
    /// `!skills [list | search <words> | show <name>]`: the skills, read
    /// only (installing stays on the command line).
    Skills(String),
    /// `!discard`: drop the turn a restart cut off here instead of picking
    /// it up.
    Discard,
    /// `!blueprint [name [answers] | confirm | cancel]`: a scheduled job
    /// from the built-in catalogue, shown before it is created.
    Blueprint(Option<String>),
}

impl RoomCommand {
    /// Commands that must act while a turn is running, so they are handled
    /// as the message arrives rather than queued behind that turn.
    pub fn is_immediate(&self) -> bool {
        // Stopping a job's run, and the scheduler's state, cannot wait for
        // the chat's turn to end; the rest of `!cron` takes its turn.
        if let Self::Cron(args) = self {
            return args
                .first()
                .is_some_and(|a| matches!(a.to_ascii_lowercase().as_str(), "cancel" | "status"));
        }
        matches!(
            self,
            Self::Stop
                | Self::Kanban(_)
                | Self::Approve(_)
                | Self::Deny(_)
                | Self::ApproveSession
                | Self::ApproveAlways
                | Self::QueueList
                | Self::QueueClear
                | Self::Steer(_)
                | Self::Btw(_)
                | Self::Bg(_)
                | Self::Approvals(_)
                | Self::Goal(_)
                | Self::Agents(_)
                | Self::Verbose
                | Self::SetHome
                | Self::Mention(_)
                | Self::Heartbeat(_)
                | Self::Loop(_)
                | Self::Busy(_)
                | Self::Footer(_)
        )
    }
}

/// The short `!help`: one line per topic with its most used commands. It
/// stays well inside one Telegram message (4096 characters) with room to
/// grow; `!help <command>` and `!help <topic>` give the details
/// ([`help_for`]).
pub const HELP: &str = "Commands (type them as !name):\n\
Conversation: !new · !retry · !undo · !stop · !title · !topic · !sessions · !resume · !branch · !rewind · !save · !compress · !discard · !handoff\n\
Model and usage: !model · !fast · !personality · !status · !usage · !insights · !footer\n\
While I work: !queue (!q) · !steer (!s) · !btw · !bg · !busy · !agents\n\
Approvals: !approve · !deny · !approvals · !yolo\n\
Memory and skills: !memory · !refine · !proposals · !accept · !reject · !learn · !skills · !reload-skills · !bundle · !<skill>\n\
Code and files: !context · !diff · !init · !plan · !review · !rollback\n\
Goals and schedules: !goal · !loop · !heartbeat · !cron · !blueprint · !kanban\n\
This room: !verbose · !mention · !sethome · !whoami\n\
!help <command> — what one does and how to use it; !help <topic>: conversation, model, work, approvals, memory, code, schedules, room";

/// [`HELP`] for a platform where commands start with `prefix` (`/` on
/// Telegram).
pub fn help(prefix: &str) -> String {
    HELP.replace('!', prefix)
}

/// What `!help <topic>` shows: the topic's title, the words that name it,
/// and one line per command (with `!` as the prefix).
const TOPICS: &[(&str, &[&str], &[&str])] = &[
    (
        "Conversation",
        &["conversation", "conversations", "chat"],
        &[
            "!new [title] — start a fresh conversation in this room (the old one is kept); !reset is the same",
            "!retry — ask your last message again",
            "!undo — remove your last message and my reply",
            "!stop — stop what I am doing now",
            "!title [text] — show or set this conversation's title",
            "!topic [name] — open a new topic in this chat (Telegram private chats with topics and forum groups, Discord and Matrix threads): a conversation of its own",
            "!sessions [all|search <text>] — this chat's conversations; !resume <n|title> goes back to one",
            "!branch [title] — copy our conversation so far into a new one and continue there",
            "!handoff cli — hand this conversation to the terminal (`casper -r <id>` continues it there); alone, which session this is",
            "!rewind [n] — take back the last n exchanges (default 1)",
            "!save [md|json|html] — this conversation as a file, sent here (Markdown by default)",
            "!compress [focus] — summarise the older part of our conversation now (focus: what to keep)",
            "!discard — drop the answer a restart cut off here instead of picking it up",
        ],
    ),
    (
        "Model and usage",
        &["model", "models", "usage", "cost"],
        &[
            "!model [id|provider:model|alias|reset] [--global] [--reasoning level] — pick from a list, or switch this room (--global saves it; --once: the next turn only)",
            "!fast [on|off] — priority processing where the provider offers it",
            "!personality [list|<name>|off] — a tone for this conversation (concise, …); alone, the one in use",
            "!status — model, session, usage and how approvals work",
            "!usage — tokens and cost for this conversation",
            "!insights [days] — sessions, tokens, cost and tools over the last 30 days (or as many as you say)",
            "!footer [on|off] — a last line under my replies: model, tokens in/out, time and cost",
        ],
    ),
    (
        "While I work",
        &["work", "working", "busy"],
        &[
            "While I work, a new message redirects me (or waits, or joins in: busy_input_mode).",
            "!busy [interrupt|queue|steer] — what a message typed while I work does in this conversation",
            "!queue [text|clear] (or !q) — list the messages waiting for my turn to end, add one, or drop them",
            "!steer <text> (or !s) — add to what I am doing, after my next step",
            "!btw <question> — ask aside; I keep working",
            "!bg [prompt|stop <n>] — run a prompt in the background; alone, list them",
            "!agents [id|stop <id>|steer <id> <text>] — my helpers and background processes",
        ],
    ),
    (
        "Approvals",
        &["approvals", "approval", "approve"],
        &[
            "!approve / !approve session / !deny [reason] — answer the approval I am waiting for (✅ / 🔁 / ❌); a reason after !deny tells me why, or what to do instead",
            "!approve always — allow it and save the rule the approval offers (📌)",
            "!approvals [ask|auto|smart|never] [save] — how I ask before commands in this conversation",
            "!yolo [save] — approvals auto here; dangerous commands still ask",
        ],
    ),
    (
        "Memory and skills",
        &["memory", "skills", "learning"],
        &[
            "!memory [user|pending] — what I remember; !memory approve|reject <id> decides on memory changes waiting for a yes",
            "!refine [focus] — review our conversation now for memories and skills, and say what I kept",
            "!proposals — skills I proposed from our work; ✅/❌ on a proposal's notice, or !accept <id> / !reject <id>, decides (!accept <id> --description \"…\" with a description of yours)",
            "!learn <url|path|text> — turn a source into a skill, written at once or proposed (a large one gets reference files)",
            "!skills [list|search <words>|show <name>] — my skills (read only); !reload-skills makes this conversation see new or changed ones",
            "!bundle [name] [prompt] — load a bundle of skills for this message; alone, the bundles",
            "!<skill> [prompt] — use one of my skills for this message",
        ],
    ),
    (
        "Code and files",
        &["code", "files", "workspace"],
        &[
            "!context — what fills my context window, part by part",
            "!diff [--stat] [path…] — the workspace's changes since this conversation started",
            "!init [notes] — write or refresh AGENTS.md from the repository (asks first, like any write)",
            "!plan <task> — a plan only, nothing changed; !plan go carries it out",
            "!review [focus] — an independent reviewer checks our recent work and reports back here",
            "!rollback [n] — list the files I changed per turn, or put a turn's files back (asks first)",
        ],
    ),
    (
        "Goals and schedules",
        &["schedules", "schedule", "goals", "routines"],
        &[
            "!goal [text|status|pause|resume|clear] — a goal I keep working toward, turn after turn",
            "!loop <interval> <prompt> [--times n] — repeat a prompt here; !loop status|pause|resume|stop",
            "!heartbeat every <interval> [prompt] — check in when this conversation is idle that long; !heartbeat status|pause|resume|clear",
            "!cron — scheduled jobs for this chat; !cron status; !cron run|pause|resume|cancel|remove <id>",
            "!blueprint [name] — a scheduled job from ready-made ones (daily digest, price watch, …): answer its questions, see the job, then !blueprint confirm",
            "!kanban [board | #card] — the board we share for longer work; !kanban help for add, move, assign, comment, link, archive, next, watch",
        ],
    ),
    (
        "This room",
        &["room", "group", "this"],
        &[
            "!verbose — how much of my tool activity this room sees: off, new, all, verbose (cycles)",
            "!mention [on|off|default] — in a group: answer only when mentioned, or every message",
            "!sethome — make this chat where scheduled results and messages go (admins)",
            "!whoami — who I think you are",
            "!help [command|topic] — the short list, or more on one command or topic",
        ],
    ),
];

/// Other names a command answers to, and the name its help is under.
pub const ALIASES: &[(&str, &str)] = &[
    ("cancel", "stop"),
    ("abort", "stop"),
    ("allow", "approve"),
    ("yes", "approve"),
    ("no", "deny"),
    ("proposal", "proposals"),
    ("board", "kanban"),
    ("jobs", "cron"),
    ("compact", "compress"),
    ("helpers", "agents"),
    ("tasks", "agents"),
    ("background", "bg"),
    ("rename", "title"),
    ("export", "save"),
    ("switch", "resume"),
    ("fork", "branch"),
    ("stats", "insights"),
    ("reloadskills", "reload-skills"),
    ("memories", "memory"),
    ("bundles", "bundle"),
    ("progress", "verbose"),
    ("set-home", "sethome"),
    ("mentions", "mention"),
    ("ctx", "context"),
    ("hb", "heartbeat"),
    ("commands", "help"),
];

/// The topic of `!help <topic>` in a message, if one is given: the word
/// after the name, lowercase, without a typed prefix (`!help /model`).
pub fn help_topic(text: &str) -> Option<String> {
    let mut words = text.split_whitespace();
    words.next()?;
    let word = words.next()?;
    let word = word.trim_start_matches(['!', '/']).to_ascii_lowercase();
    (!word.is_empty()).then(|| word.replace('_', "-"))
}

/// Whether `line` names the command `!name` (not one that starts with it).
fn names(line: &str, name: &str) -> bool {
    let needle = format!("!{name}");
    line.match_indices(&needle).any(|(at, _)| {
        line[at + needle.len()..]
            .chars()
            .next()
            .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    })
}

/// What `!help <topic>` says (with `!` as the prefix): a topic's lines
/// under its title, or the lines that name the command; `None` when
/// nothing is called that.
pub fn help_for(topic: &str) -> Option<String> {
    let topic = topic.trim_start_matches(['!', '/']).to_ascii_lowercase();
    if let Some((title, _, lines)) = TOPICS
        .iter()
        .find(|(_, words, _)| words.contains(&topic.as_str()))
    {
        return Some(format!("{title}:\n{}", lines.join("\n")));
    }
    let name = ALIASES
        .iter()
        .find(|(alias, _)| *alias == topic)
        .map_or(topic.as_str(), |(_, name)| name);
    let lines: Vec<&str> = TOPICS
        .iter()
        .flat_map(|(_, _, lines)| lines.iter().copied())
        .filter(|line| names(line, name))
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// The reply to `!help <topic>` when nothing is called that.
pub fn unknown_topic(prefix: &str, topic: &str) -> String {
    format!("There is no command or topic “{topic}”.\n{}", help(prefix))
}

/// The commands a platform menu lists (Telegram's `/` menu): name without
/// prefix, and a short description.
pub const MENU: [(&str, &str); 56] = [
    ("new", "Start a fresh conversation (the old one is kept)"),
    (
        "status",
        "Model, conversation, usage and how approvals work",
    ),
    ("model", "Pick a model, or switch: /model <provider:model>"),
    ("fast", "Priority processing: /fast on or /fast off"),
    (
        "personality",
        "A tone for this conversation: /personality list, <name> or off",
    ),
    ("undo", "Remove your last message and my reply"),
    ("retry", "Ask your last message again"),
    ("stop", "Stop what I am doing now"),
    (
        "approve",
        "Allow what I am waiting for (/approve session: for the session)",
    ),
    ("deny", "Refuse what I am waiting for"),
    ("usage", "Tokens and cost for this conversation"),
    ("proposals", "Skills I proposed from our work"),
    (
        "accept",
        "Accept skill proposals: /accept <id> [<id>…] or /accept all",
    ),
    (
        "reject",
        "Reject skill proposals: /reject <id> [<id>…] or /reject all",
    ),
    (
        "rollback",
        "Undo my file changes: /rollback lists, /rollback <n> restores",
    ),
    (
        "cron",
        "Scheduled jobs for this chat: /cron remove <id> stops one",
    ),
    (
        "blueprint",
        "A scheduled job from ready-made ones: /blueprint [name]",
    ),
    (
        "kanban",
        "The board we share: /kanban [board | #card], /kanban help for the rest",
    ),
    (
        "compress",
        "Summarise the older part of our conversation now",
    ),
    (
        "refine",
        "Review our conversation now for memories and skills",
    ),
    (
        "learn",
        "Make a skill from a source: /learn <url|path|text>",
    ),
    (
        "review",
        "An independent reviewer checks our recent work: /review [focus]",
    ),
    ("bundle", "Load a bundle of skills: /bundle <name> [prompt]"),
    ("title", "Show or set this conversation's title"),
    (
        "topic",
        "Open a new topic here, a conversation of its own: /topic [name]",
    ),
    ("sessions", "This chat's conversations"),
    ("resume", "Go back to a conversation: /resume <n|title>"),
    (
        "branch",
        "Copy our conversation into a new one and continue there",
    ),
    ("rewind", "Take back the last exchanges: /rewind [n]"),
    (
        "handoff",
        "Hand this conversation to the terminal: /handoff cli",
    ),
    ("save", "This conversation as a file (md, json or html)"),
    ("insights", "Usage over the last 30 days: /insights [days]"),
    (
        "skills",
        "My skills: /skills search <words>, /skills show <name>",
    ),
    (
        "reload_skills",
        "See new or changed skills without starting over",
    ),
    (
        "queue",
        "Messages waiting for my turn: /queue <text> adds, /queue clear drops",
    ),
    ("steer", "Add to what I am doing: /steer <text>"),
    (
        "busy",
        "What a message sent while I work does: /busy interrupt|queue|steer",
    ),
    ("btw", "Ask aside while I work: /btw <question>"),
    ("bg", "Run a prompt in the background: /bg <prompt>"),
    (
        "agents",
        "My helpers and background processes: /agents stop <id>",
    ),
    (
        "approvals",
        "How I ask before commands: /approvals ask|auto|smart|never",
    ),
    ("yolo", "Approvals auto here; dangerous commands still ask"),
    ("goal", "A goal I keep working toward: /goal <text>"),
    (
        "loop",
        "Repeat a prompt here: /loop 10m <prompt>, /loop stop",
    ),
    (
        "heartbeat",
        "A check-in when idle: /heartbeat every 30m, /heartbeat clear",
    ),
    ("context", "What fills my context window"),
    (
        "diff",
        "The workspace's changes since this conversation started",
    ),
    ("init", "Write or refresh AGENTS.md from the repository"),
    (
        "plan",
        "A plan only, nothing changed: /plan <task>, /plan go",
    ),
    (
        "verbose",
        "How much tool activity this chat sees (off, new, all, verbose)",
    ),
    (
        "mention",
        "In a group: /mention on (only when mentioned) or off",
    ),
    (
        "footer",
        "A line under my replies: model, tokens, time, cost (/footer on|off)",
    ),
    (
        "discard",
        "Drop the answer a restart cut off instead of resuming it",
    ),
    ("sethome", "Make this chat the home channel (admins)"),
    ("whoami", "Who I think you are"),
    ("help", "List the commands"),
];

/// Whether the words after `model` are a target and its options:
/// `--global`/`-g`, `--provider <p>`, `--reasoning <level>` (or `=value`),
/// `reset`, and at most one other word.
/// `all`, one word, or several proposal ids (`p-…`, spaces or commas).
fn proposal_ids(tail: Option<&str>) -> bool {
    let words: Vec<&str> = tail
        .unwrap_or("")
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|w| !w.is_empty())
        .collect();
    words.len() == 1 || (words.len() > 1 && words.iter().all(|w| w.starts_with("p-")))
}

/// `accept`'s words: ids as for `reject`, or one proposal id followed by
/// `--description <text>` (a description of the person's own for it).
fn accept_args(tail: Option<&str>) -> bool {
    let text = tail.unwrap_or("");
    match text.find("--description") {
        Some(at) if at > 0 && text[..at].ends_with(char::is_whitespace) => {
            let ids: Vec<&str> = text[..at]
                .split(|c: char| c.is_whitespace() || c == ',')
                .filter(|w| !w.is_empty())
                .collect();
            // Several ids are still the command (its answer says the
            // description goes with one).
            !ids.is_empty() && ids.iter().all(|w| w.starts_with("p-"))
        }
        _ => proposal_ids(tail),
    }
}

fn model_options(tail: &str) -> bool {
    let mut words = tail.split_whitespace();
    let mut targets = 0;
    while let Some(word) = words.next() {
        match word {
            "--global" | "-g" | "--save" | "reset" | "--reset" | "--once" => {}
            "--provider" | "-p" | "--reasoning" | "-r" => {
                if words.next().is_none() {
                    return false;
                }
            }
            w if w.starts_with("--provider=") || w.starts_with("--reasoning=") => {}
            w if w.starts_with('-') => return false,
            _ => {
                targets += 1;
                if targets > 1 {
                    return false;
                }
            }
        }
    }
    true
}

/// The words a `!kanban` action takes after its name: (fewest, most).
fn kanban_arity(action: &str) -> Option<(usize, usize)> {
    Some(match action {
        "add" => (1, usize::MAX),
        "comment" => (2, usize::MAX),
        "link" => (3, usize::MAX),
        "show" | "archive" => (1, 1),
        "move" | "assign" => (2, 2),
        "next" | "unwatch" | "list" => (0, 1),
        "watch" => (0, 2),
        "boards" | "watching" | "help" => (0, 0),
        _ => return None,
    })
}

/// Parse a room message as a command, or `None` for chat text.
pub fn parse(text: &str) -> Option<RoomCommand> {
    let text = text.trim();
    let rest = text.strip_prefix('!').or_else(|| text.strip_prefix('/'))?;
    let mut words = rest.split_whitespace();
    let name = words.next()?.to_ascii_lowercase().replace('_', "-");
    if name == "cron" || name == "jobs" {
        let args: Vec<String> = words.map(str::to_string).collect();
        // `!cron` alone, or an action and one job: anything longer is chat.
        return (args.len() <= 2).then_some(RoomCommand::Cron(args));
    }
    // Everything after the name, as typed (titles have spaces).
    let tail = rest
        .split_once(char::is_whitespace)
        .map(|(_, tail)| tail.trim().to_string())
        .filter(|tail| !tail.is_empty());
    let arg = words.next().map(str::to_string);
    let extra = words.next().is_some();
    let command = match name.as_str() {
        "help" | "commands" => RoomCommand::Help,
        "new" | "reset" => RoomCommand::New(tail),
        "status" => RoomCommand::Status,
        "model" if !extra => RoomCommand::Model(arg),
        // A target and the known options only; other words make it chat.
        "model" if model_options(tail.as_deref().unwrap_or("")) => RoomCommand::Model(tail),
        "fast" if !extra => match arg.as_deref() {
            None => RoomCommand::Fast(None),
            Some(a @ ("on" | "off" | "status")) => RoomCommand::Fast(Some(a.into())),
            Some(_) => return None,
        },
        "undo" => RoomCommand::Undo,
        "retry" => RoomCommand::Retry,
        "stop" | "cancel" | "abort" => RoomCommand::Stop,
        "approve" | "allow" | "yes" if arg.as_deref() == Some("session") => {
            RoomCommand::ApproveSession
        }
        "approve" | "allow" | "yes" if arg.as_deref() == Some("always") => {
            RoomCommand::ApproveAlways
        }
        "approve" | "allow" | "yes" => RoomCommand::Approve(true),
        "deny" => match tail {
            Some(reason) => RoomCommand::Deny(reason),
            None => RoomCommand::Approve(false),
        },
        "no" => RoomCommand::Approve(false),
        "usage" | "cost" => RoomCommand::Usage,
        "whoami" => RoomCommand::Whoami,
        "proposals" | "proposal" if arg.is_none() => RoomCommand::Proposals,
        // One id, several, or `all`; other words make it chat.
        "accept" if accept_args(tail.as_deref()) => RoomCommand::Accept(tail?),
        "reject" if proposal_ids(tail.as_deref()) => RoomCommand::Reject(tail?),
        "rollback" if !extra => RoomCommand::Rollback(arg),
        "kanban" | "board" => {
            // An action takes the rest of the line (a title, a comment);
            // anything else is a board or a card, alone.
            let action = arg.as_deref().map(str::to_ascii_lowercase);
            let words_after = tail
                .as_deref()
                .map(|t| t.split_whitespace().count().saturating_sub(1))
                .unwrap_or(0);
            match action.as_deref().and_then(kanban_arity) {
                Some((least, most)) if words_after >= least && words_after <= most => {
                    RoomCommand::Kanban(tail)
                }
                Some(_) => return None,
                None if !extra => RoomCommand::Kanban(arg),
                None => return None,
            }
        }
        "refine" => RoomCommand::Refine(tail),
        "blueprint" | "blueprints" => RoomCommand::Blueprint(tail),
        "learn" => RoomCommand::Learn(tail.unwrap_or_default()),
        "review" => RoomCommand::Review(tail),
        "curator" => RoomCommand::Curator(tail.unwrap_or_default()),
        "bundle" | "bundles" => RoomCommand::Bundle(tail.unwrap_or_default()),
        "compress" | "compact" => {
            // The focus is everything after the name, in the user's words.
            let focus = rest
                .split_once(char::is_whitespace)
                .map(|(_, focus)| focus.trim().to_string())
                .filter(|focus| !focus.is_empty());
            RoomCommand::Compress(focus)
        }
        // `yolo` is `approvals auto` (dangerous commands still ask).
        "yolo" => RoomCommand::Approvals(
            format!("yolo {}", tail.unwrap_or_default())
                .trim()
                .to_string(),
        ),
        "agents" | "helpers" | "tasks" => RoomCommand::Agents(
            rest.split_once(char::is_whitespace)
                .map(|(_, after)| after.trim().to_string())
                .unwrap_or_default(),
        ),
        "queue" | "q" | "steer" | "s" | "btw" | "bg" | "background" | "approvals" | "approval"
        | "goal" => {
            let after = rest
                .split_once(char::is_whitespace)
                .map(|(_, after)| after.trim().to_string())
                .unwrap_or_default();
            match name.as_str() {
                "queue" | "q" => match after.as_str() {
                    "" | "list" => RoomCommand::QueueList,
                    "clear" => RoomCommand::QueueClear,
                    _ => RoomCommand::QueueAdd(after),
                },
                "steer" | "s" if !after.is_empty() => RoomCommand::Steer(after),
                "btw" if !after.is_empty() => RoomCommand::Btw(after),
                "steer" | "s" | "btw" => return None,
                "bg" | "background" => RoomCommand::Bg(after),
                "approvals" | "approval" => RoomCommand::Approvals(after),
                _ => RoomCommand::Goal(after),
            }
        }
        "title" | "rename" => RoomCommand::Title(tail),
        "topic" => RoomCommand::Topic(tail),
        "save" | "export" if !extra => match arg.as_deref() {
            None => RoomCommand::Save(None),
            Some(f @ ("md" | "markdown" | "json" | "html")) => RoomCommand::Save(Some(f.into())),
            Some(_) => return None,
        },
        "sessions" | "conversations" => match arg.as_deref().map(str::to_ascii_lowercase) {
            None => RoomCommand::Sessions(None),
            Some(a) if a == "all" && !extra => RoomCommand::Sessions(Some("all".into())),
            // `search` and the words to look for.
            Some(a) if (a == "search" || a == "find") && extra => {
                let words = tail
                    .as_deref()
                    .and_then(|t| t.split_once(char::is_whitespace))
                    .map(|(_, w)| w.trim().to_string())
                    .unwrap_or_default();
                RoomCommand::Sessions(Some(format!("search {words}")))
            }
            Some(_) => return None,
        },
        "resume" | "switch" => RoomCommand::Resume(tail),
        "branch" | "fork" => RoomCommand::Branch(tail),
        "rewind" if !extra => match arg.as_deref().map(str::parse::<usize>) {
            None => RoomCommand::Rewind(1),
            Some(Ok(n @ 1..=100)) => RoomCommand::Rewind(n),
            Some(_) => return None,
        },
        "insights" | "stats" if !extra => match arg.as_deref().map(str::parse::<u32>) {
            None => RoomCommand::Insights(None),
            Some(Ok(days @ 1..=365)) => RoomCommand::Insights(Some(days)),
            Some(_) => return None,
        },
        "busy" if !extra => match arg.as_deref().map(str::to_ascii_lowercase).as_deref() {
            None => RoomCommand::Busy(None),
            Some(m @ ("interrupt" | "queue" | "steer")) => RoomCommand::Busy(Some(m.into())),
            Some(_) => return None,
        },
        "footer" if !extra => match arg.as_deref().map(str::to_ascii_lowercase).as_deref() {
            None => RoomCommand::Footer(None),
            Some("on") => RoomCommand::Footer(Some(true)),
            Some("off") => RoomCommand::Footer(Some(false)),
            Some(_) => return None,
        },
        "reload-skills" | "reloadskills" if arg.is_none() => RoomCommand::ReloadSkills,
        "skills" => {
            // What follows the action word (`!skills approve p-1 p-2`).
            let after = tail
                .as_deref()
                .and_then(|t| t.split_once(char::is_whitespace))
                .map(|(_, rest)| rest.trim().to_string())
                .filter(|rest| !rest.is_empty());
            match arg.as_deref().map(str::to_ascii_lowercase).as_deref() {
                None | Some("list") if !extra => RoomCommand::Skills(String::new()),
                Some("search" | "show") if extra => RoomCommand::Skills(tail.unwrap_or_default()),
                // The proposals, in the words of the skill-approval commands.
                Some("pending") if !extra => RoomCommand::Proposals,
                Some("approve" | "apply") if extra && proposal_ids(after.as_deref()) => {
                    RoomCommand::Accept(after?)
                }
                Some("reject" | "deny" | "drop") if extra && proposal_ids(after.as_deref()) => {
                    RoomCommand::Reject(after?)
                }
                // Alone: the usage. `diff` one id; `approval` alone, on or off.
                Some("approve" | "apply" | "reject" | "deny" | "drop") if !extra => {
                    RoomCommand::Skills(tail.unwrap_or_default())
                }
                Some("diff")
                    if after
                        .as_deref()
                        .is_none_or(|a| !a.contains(char::is_whitespace)) =>
                {
                    RoomCommand::Skills(tail.unwrap_or_default())
                }
                Some("approval" | "mode")
                    if after.as_deref().is_none_or(|a| {
                        matches!(a.to_ascii_lowercase().as_str(), "on" | "off")
                    }) =>
                {
                    RoomCommand::Skills(tail.unwrap_or_default())
                }
                // The notes kept beside read-only skills: all of them, one
                // skill's, or `<name> checked|clear`.
                Some("notes")
                    if after.as_deref().is_none_or(|a| {
                        let words: Vec<String> =
                            a.split_whitespace().map(str::to_ascii_lowercase).collect();
                        words.len() == 1
                            || (words.len() == 2
                                && matches!(words[1].as_str(), "checked" | "clear"))
                    }) =>
                {
                    RoomCommand::Skills(tail.unwrap_or_default())
                }
                _ => return None,
            }
        }
        "discard" if arg.is_none() => RoomCommand::Discard,
        "memory" | "memories" => RoomCommand::Memory(tail.unwrap_or_default()),
        "verbose" | "progress" if arg.is_none() => RoomCommand::Verbose,
        "sethome" | "set-home" if arg.is_none() => RoomCommand::SetHome,
        "mention" | "mentions" if !extra => match arg.as_deref() {
            None => RoomCommand::Mention(None),
            Some(a @ ("on" | "off" | "default")) => RoomCommand::Mention(Some(a.into())),
            Some(_) => return None,
        },
        "context" | "ctx" if arg.is_none() => RoomCommand::Context,
        // `!diff`, `!diff --stat`, `!diff src/main.rs`: the flag and paths
        // (words with a `/` or a `.`); other words make it chat.
        "diff"
            if tail.as_deref().is_none_or(|t| {
                t.split_whitespace().count() <= 5
                    && t.split_whitespace().all(|w| {
                        w == "--stat"
                            || (!w.starts_with('-') && (w.contains('/') || w.contains('.')))
                    })
            }) =>
        {
            RoomCommand::Diff(tail)
        }
        "init" => RoomCommand::Init(tail),
        "plan" => RoomCommand::Plan(tail?),
        "heartbeat" | "hb" => RoomCommand::Heartbeat(tail.unwrap_or_default()),
        "loop" => RoomCommand::Loop(tail.unwrap_or_default()),
        _ => return None,
    };
    Some(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_commands_keep_their_words() {
        assert_eq!(parse("!memory"), Some(RoomCommand::Memory(String::new())));
        assert_eq!(
            parse("!memory pending"),
            Some(RoomCommand::Memory("pending".into()))
        );
        assert_eq!(
            parse("/memory approve mem-1a2b"),
            Some(RoomCommand::Memory("approve mem-1a2b".into()))
        );
        assert!(!parse("!memory").unwrap().is_immediate());
        assert!(HELP.contains("!memory"));
    }

    #[test]
    fn known_names_are_commands_and_everything_else_is_chat() {
        assert_eq!(parse("!new"), Some(RoomCommand::New(None)));
        assert_eq!(parse("  !RESET "), Some(RoomCommand::New(None)));
        assert_eq!(parse("/status"), Some(RoomCommand::Status));
        assert_eq!(parse("!model"), Some(RoomCommand::Model(None)));
        assert_eq!(
            parse("!model glm-5.3"),
            Some(RoomCommand::Model(Some("glm-5.3".into())))
        );
        assert_eq!(
            parse("!model glm-5.3 please"),
            None,
            "extra words: not a command"
        );
        assert_eq!(parse("!stop"), Some(RoomCommand::Stop));
        assert_eq!(parse("!approve"), Some(RoomCommand::Approve(true)));
        assert_eq!(parse("!deny"), Some(RoomCommand::Approve(false)));
        assert_eq!(
            parse("!deny use the staging database instead"),
            Some(RoomCommand::Deny("use the staging database instead".into()))
        );
        assert!(parse("!deny not now").unwrap().is_immediate());
        assert_eq!(parse("!approve session"), Some(RoomCommand::ApproveSession));
        assert!(parse("!approve session").unwrap().is_immediate());
        assert_eq!(parse("!approve always"), Some(RoomCommand::ApproveAlways));
        assert!(parse("/approve always").unwrap().is_immediate());
        assert_eq!(parse("!wow that worked"), None);
        assert_eq!(parse("hello !new"), None);
        assert_eq!(parse("!"), None);
        assert!(parse("!stop").unwrap().is_immediate());
        assert!(!parse("!new").unwrap().is_immediate());
        assert_eq!(parse("!proposals"), Some(RoomCommand::Proposals));
        assert_eq!(
            parse("!accept p-123"),
            Some(RoomCommand::Accept("p-123".into()))
        );
        assert_eq!(
            parse("!reject p-9"),
            Some(RoomCommand::Reject("p-9".into()))
        );
        assert_eq!(parse("!accept"), None, "an id is required");
        assert_eq!(parse("!accept the offer please"), None);
        assert_eq!(
            parse("!accept all"),
            Some(RoomCommand::Accept("all".into()))
        );
        assert_eq!(
            parse("!accept p-1 p-2, p-3"),
            Some(RoomCommand::Accept("p-1 p-2, p-3".into()))
        );
        assert_eq!(
            parse("/reject p-1,p-2"),
            Some(RoomCommand::Reject("p-1,p-2".into()))
        );
        assert_eq!(parse("!accept p-1 and the rest"), None);
        // One id with a description of the person's own.
        assert_eq!(
            parse("!accept p-1 --description \"Clean PHP sessions.\""),
            Some(RoomCommand::Accept(
                "p-1 --description \"Clean PHP sessions.\"".into()
            ))
        );
        assert_eq!(
            parse("!accept p-1 p-2 --description Clean."),
            Some(RoomCommand::Accept("p-1 p-2 --description Clean.".into())),
            "the answer says a description goes with one id"
        );
        assert_eq!(parse("!accept the --description of it"), None);
        // The skill-approval words.
        assert_eq!(parse("!skills pending"), Some(RoomCommand::Proposals));
        assert_eq!(
            parse("!skills approve all"),
            Some(RoomCommand::Accept("all".into()))
        );
        assert_eq!(
            parse("/skills apply p-1 p-2"),
            Some(RoomCommand::Accept("p-1 p-2".into()))
        );
        assert_eq!(
            parse("!skills reject all"),
            Some(RoomCommand::Reject("all".into()))
        );
        assert_eq!(
            parse("!skills drop p-1"),
            Some(RoomCommand::Reject("p-1".into()))
        );
        assert_eq!(
            parse("!skills approve"),
            Some(RoomCommand::Skills("approve".into()))
        );
        assert_eq!(
            parse("!skills diff p-1"),
            Some(RoomCommand::Skills("diff p-1".into()))
        );
        // The notes kept beside read-only skills.
        for (text, args) in [
            ("!skills notes", "notes"),
            ("!skills notes himalaya", "notes himalaya"),
            ("!skills notes himalaya clear", "notes himalaya clear"),
            ("!skills notes himalaya Checked", "notes himalaya Checked"),
        ] {
            assert_eq!(
                parse(text),
                Some(RoomCommand::Skills(args.into())),
                "{text}"
            );
        }
        // Anything else after it is a message, not a command.
        assert_eq!(parse("!skills notes himalaya are great"), None);
        assert_eq!(
            parse("!skills approval off"),
            Some(RoomCommand::Skills("approval off".into()))
        );
        assert_eq!(
            parse("!skills approval"),
            Some(RoomCommand::Skills("approval".into()))
        );
        assert_eq!(parse("!skills approve whatever you think"), None);
        assert_eq!(parse("!skills approval is annoying"), None);
        assert_eq!(parse("!rollback"), Some(RoomCommand::Rollback(None)));
        assert_eq!(
            parse("!rollback 2"),
            Some(RoomCommand::Rollback(Some("2".into())))
        );
        assert_eq!(parse("!rollback all of it please"), None);
        assert!(!parse("!rollback 1").unwrap().is_immediate());
        assert_eq!(parse("!cron"), Some(RoomCommand::Cron(vec![])));
        assert_eq!(
            parse("/cron remove j1a2b3c"),
            Some(RoomCommand::Cron(vec!["remove".into(), "j1a2b3c".into()]))
        );
        assert_eq!(parse("!cron is great, schedule more jobs"), None);
        assert!(!parse("!cron").unwrap().is_immediate());
        assert_eq!(parse("!kanban"), Some(RoomCommand::Kanban(None)));
        assert_eq!(
            parse("!kanban #12"),
            Some(RoomCommand::Kanban(Some("#12".into())))
        );
        assert_eq!(parse("!kanban boards are fun"), None);
        // The whole board from the chat, also while a turn runs.
        assert_eq!(
            parse("!kanban add @agent Plan the trip"),
            Some(RoomCommand::Kanban(Some("add @agent Plan the trip".into())))
        );
        assert_eq!(
            parse("/kanban move #3 done"),
            Some(RoomCommand::Kanban(Some("move #3 done".into())))
        );
        assert_eq!(
            parse("!kanban comment #3 booked the train"),
            Some(RoomCommand::Kanban(Some(
                "comment #3 booked the train".into()
            )))
        );
        assert_eq!(
            parse("!kanban watch main wake"),
            Some(RoomCommand::Kanban(Some("watch main wake".into())))
        );
        assert_eq!(parse("!kanban move #3"), None, "a column is needed");
        assert_eq!(parse("!kanban add"), None, "a title is needed");
        assert!(parse("!kanban").unwrap().is_immediate());
        assert!(parse("!kanban archive #2").unwrap().is_immediate());
        // Stopping a job's run and its status act at once; the rest waits.
        assert!(parse("!cron cancel j1a2b3c").unwrap().is_immediate());
        assert!(parse("!cron status").unwrap().is_immediate());
        assert!(!parse("!cron run j1a2b3c").unwrap().is_immediate());
        assert_eq!(
            MENU.iter()
                .filter(|(n, _)| *n == "cron" || *n == "kanban")
                .count(),
            2
        );
    }

    #[test]
    fn blueprint_takes_the_rest_of_the_line() {
        assert_eq!(parse("!blueprint"), Some(RoomCommand::Blueprint(None)));
        assert_eq!(
            parse("/blueprint daily-digest topics=AI time=07:30"),
            Some(RoomCommand::Blueprint(Some(
                "daily-digest topics=AI time=07:30".into()
            )))
        );
        assert!(!parse("!blueprint confirm").unwrap().is_immediate());
        assert!(HELP.contains("!blueprint"));
        assert!(MENU.iter().any(|(name, _)| *name == "blueprint"));
        assert!(help_for("blueprint").unwrap().contains("confirm"));
    }

    #[test]
    fn refine_is_a_command_with_an_optional_focus() {
        assert_eq!(parse("!refine"), Some(RoomCommand::Refine(None)));
        assert_eq!(parse("/refine"), Some(RoomCommand::Refine(None)));
        // The rest of the line is what the reviews look for first.
        assert_eq!(
            parse("!refine the deploy steps"),
            Some(RoomCommand::Refine(Some("the deploy steps".into())))
        );
        assert!(!parse("!refine").unwrap().is_immediate());
        assert!(HELP.contains("!refine"));
        assert!(MENU.iter().any(|(name, _)| *name == "refine"));
    }

    #[test]
    fn session_commands_take_their_arguments_or_stay_chat() {
        assert_eq!(parse("!title"), Some(RoomCommand::Title(None)));
        assert_eq!(
            parse("!title  Trip to Lisbon "),
            Some(RoomCommand::Title(Some("Trip to Lisbon".into())))
        );
        assert_eq!(parse("!save"), Some(RoomCommand::Save(None)));
        assert_eq!(
            parse("/save html"),
            Some(RoomCommand::Save(Some("html".into())))
        );
        assert_eq!(parse("!save the whales"), None);
        assert_eq!(parse("!save pdf"), None);
        assert_eq!(parse("!sessions"), Some(RoomCommand::Sessions(None)));
        assert_eq!(parse("!sessions are fun"), None);
        assert_eq!(parse("!resume"), Some(RoomCommand::Resume(None)));
        assert_eq!(
            parse("!resume trip to lisbon"),
            Some(RoomCommand::Resume(Some("trip to lisbon".into())))
        );
        assert_eq!(parse("!branch"), Some(RoomCommand::Branch(None)));
        assert_eq!(
            parse("!branch by train"),
            Some(RoomCommand::Branch(Some("by train".into())))
        );
        assert_eq!(parse("!rewind"), Some(RoomCommand::Rewind(1)));
        assert_eq!(parse("!rewind 3"), Some(RoomCommand::Rewind(3)));
        assert_eq!(parse("!rewind 0"), None);
        assert_eq!(parse("!rewind the tape"), None);
        assert_eq!(parse("!insights"), Some(RoomCommand::Insights(None)));
        assert_eq!(
            parse("!topic Trip to Lisbon"),
            Some(RoomCommand::Topic(Some("Trip to Lisbon".into())))
        );
        assert_eq!(parse("!topic"), Some(RoomCommand::Topic(None)));
        for name in [
            "title", "topic", "sessions", "resume", "branch", "rewind", "save", "insights",
        ] {
            assert!(MENU.iter().any(|(n, _)| *n == name), "{name} in the menu");
            assert!(HELP.contains(&format!("!{name}")), "{name} in the help");
        }
        assert!(!parse("!resume 2").unwrap().is_immediate());
    }

    #[test]
    fn busy_commands_take_the_rest_of_the_line() {
        assert_eq!(parse("!queue"), Some(RoomCommand::QueueList));
        assert_eq!(parse("!queue clear"), Some(RoomCommand::QueueClear));
        assert_eq!(
            parse("/queue then run the tests"),
            Some(RoomCommand::QueueAdd("then run the tests".into()))
        );
        assert!(!parse("!queue later").unwrap().is_immediate(), "queued");
        assert!(parse("!queue").unwrap().is_immediate());
        assert_eq!(
            parse("!steer use the staging db"),
            Some(RoomCommand::Steer("use the staging db".into()))
        );
        assert_eq!(parse("!steer"), None, "nothing to steer with: chat");
        assert_eq!(
            parse("!btw what was the port?"),
            Some(RoomCommand::Btw("what was the port?".into()))
        );
        assert_eq!(parse("!bg"), Some(RoomCommand::Bg(String::new())));
        assert_eq!(parse("!bg stop 2"), Some(RoomCommand::Bg("stop 2".into())));
        assert_eq!(
            parse("!approvals auto save"),
            Some(RoomCommand::Approvals("auto save".into()))
        );
        assert_eq!(parse("!yolo"), Some(RoomCommand::Approvals("yolo".into())));
        assert_eq!(
            parse("/yolo save"),
            Some(RoomCommand::Approvals("yolo save".into()))
        );
        assert!(parse("!yolo").unwrap().is_immediate());
        assert!(MENU.iter().any(|(n, _)| *n == "yolo"));
        assert!(HELP.contains("!yolo"));
        assert_eq!(
            parse("!goal make CI green"),
            Some(RoomCommand::Goal("make CI green".into()))
        );
        for c in ["!steer x", "!btw x", "!bg", "!approvals", "!goal pause"] {
            assert!(parse(c).unwrap().is_immediate(), "{c}");
        }
        for name in ["queue", "steer", "btw", "bg", "approvals", "goal"] {
            assert!(MENU.iter().any(|(n, _)| *n == name), "{name}");
            assert!(HELP.contains(&format!("!{name}")), "{name}");
        }
    }

    #[test]
    fn room_switches_are_commands_alone_and_act_at_once() {
        assert_eq!(parse("!verbose"), Some(RoomCommand::Verbose));
        assert_eq!(parse("/verbose"), Some(RoomCommand::Verbose));
        assert_eq!(parse("!verbose please"), None);
        assert_eq!(parse("!sethome"), Some(RoomCommand::SetHome));
        assert_eq!(parse("/set_home"), Some(RoomCommand::SetHome));
        assert_eq!(parse("!sethome now"), None);
        assert_eq!(parse("!mention"), Some(RoomCommand::Mention(None)));
        assert_eq!(
            parse("!mention off"),
            Some(RoomCommand::Mention(Some("off".into())))
        );
        assert_eq!(parse("!mention me later"), None);
        assert_eq!(parse("!mention sometimes"), None);
        for c in ["!verbose", "!sethome", "!mention on"] {
            assert!(parse(c).unwrap().is_immediate(), "{c}");
        }
        for name in ["verbose", "sethome", "mention"] {
            assert!(MENU.iter().any(|(n, _)| *n == name), "{name}");
            assert!(HELP.contains(&format!("!{name}")), "{name}");
        }
    }

    #[test]
    fn agents_lists_or_acts_on_one_and_runs_at_once() {
        assert_eq!(parse("!agents"), Some(RoomCommand::Agents(String::new())));
        assert_eq!(
            parse("/agents stop h2"),
            Some(RoomCommand::Agents("stop h2".into()))
        );
        assert_eq!(
            parse("!agents steer h2 use the staging db"),
            Some(RoomCommand::Agents("steer h2 use the staging db".into()))
        );
        assert_eq!(parse("!tasks"), Some(RoomCommand::Agents(String::new())));
        assert!(parse("!agents").unwrap().is_immediate());
        assert!(MENU.iter().any(|(n, _)| *n == "agents"));
        assert!(HELP.contains("!agents"));
    }

    #[test]
    fn learn_review_curator_and_bundle_take_the_rest_of_the_line() {
        assert_eq!(
            parse("!learn https://example.org/guide focus on auth"),
            Some(RoomCommand::Learn(
                "https://example.org/guide focus on auth".into()
            ))
        );
        assert_eq!(parse("!learn"), Some(RoomCommand::Learn(String::new())));
        assert_eq!(parse("!review"), Some(RoomCommand::Review(None)));
        assert_eq!(
            parse("/review the error handling"),
            Some(RoomCommand::Review(Some("the error handling".into())))
        );
        assert_eq!(
            parse("!curator run"),
            Some(RoomCommand::Curator("run".into()))
        );
        assert_eq!(
            parse("!bundle ship fix it"),
            Some(RoomCommand::Bundle("ship fix it".into()))
        );
        assert_eq!(parse("!bundles"), Some(RoomCommand::Bundle(String::new())));
        for c in ["!learn x", "!review", "!curator", "!bundle x"] {
            assert!(!parse(c).unwrap().is_immediate(), "{c}");
        }
        for name in ["learn", "review", "bundle"] {
            assert!(MENU.iter().any(|(n, _)| *n == name), "{name}");
            assert!(HELP.contains(&format!("!{name}")), "{name}");
        }
    }

    #[test]
    fn compress_takes_the_rest_of_the_line_as_its_focus() {
        assert_eq!(parse("!compress"), Some(RoomCommand::Compress(None)));
        assert_eq!(
            parse("/compress keep the deploy steps  and paths"),
            Some(RoomCommand::Compress(Some(
                "keep the deploy steps  and paths".into()
            )))
        );
        assert_eq!(parse("!compact"), Some(RoomCommand::Compress(None)));
        assert!(!parse("!compress").unwrap().is_immediate());
        assert!(HELP.contains("!compress"));
        assert!(MENU.iter().any(|(name, _)| *name == "compress"));
    }

    #[test]
    fn context_diff_init_plan_loop_and_heartbeat_are_commands() {
        assert_eq!(parse("!context"), Some(RoomCommand::Context));
        assert_eq!(parse("/ctx"), Some(RoomCommand::Context));
        assert_eq!(parse("!context please"), None);
        assert_eq!(parse("!diff"), Some(RoomCommand::Diff(None)));
        assert_eq!(
            parse("!diff --stat src/"),
            Some(RoomCommand::Diff(Some("--stat src/".into())))
        );
        assert_eq!(parse("!diff between the two"), None, "chat");
        assert_eq!(parse("!init"), Some(RoomCommand::Init(None)));
        assert_eq!(
            parse("!init mention the docs folder"),
            Some(RoomCommand::Init(Some("mention the docs folder".into())))
        );
        assert_eq!(
            parse("!plan move the API to v2"),
            Some(RoomCommand::Plan("move the API to v2".into()))
        );
        assert_eq!(parse("!plan go"), Some(RoomCommand::Plan("go".into())));
        assert_eq!(parse("!plan"), None, "a task is needed");
        assert_eq!(
            parse("!loop 10m check the deploy"),
            Some(RoomCommand::Loop("10m check the deploy".into()))
        );
        assert_eq!(parse("!loop"), Some(RoomCommand::Loop(String::new())));
        assert_eq!(
            parse("/hb every 30m"),
            Some(RoomCommand::Heartbeat("every 30m".into()))
        );
        assert!(parse("!loop stop").unwrap().is_immediate());
        assert!(parse("!heartbeat").unwrap().is_immediate());
        assert!(!parse("!plan x").unwrap().is_immediate());
        assert!(!parse("!init").unwrap().is_immediate());
        for name in ["loop", "heartbeat", "context", "diff", "init", "plan"] {
            assert!(MENU.iter().any(|(n, _)| *n == name), "{name}");
            assert!(HELP.contains(&format!("!{name}")), "{name}");
        }
    }

    #[test]
    fn model_takes_its_options_and_fast_its_switch() {
        assert_eq!(
            parse("!model openrouter:x/y --global --reasoning high"),
            Some(RoomCommand::Model(Some(
                "openrouter:x/y --global --reasoning high".into()
            )))
        );
        assert_eq!(
            parse("/model reset"),
            Some(RoomCommand::Model(Some("reset".into())))
        );
        assert_eq!(
            parse("!model --reasoning=max"),
            Some(RoomCommand::Model(Some("--reasoning=max".into())))
        );
        assert_eq!(
            parse("!model gpt-5 --provider openai-codex -g"),
            Some(RoomCommand::Model(Some(
                "gpt-5 --provider openai-codex -g".into()
            )))
        );
        // Words that are not options make it chat.
        assert_eq!(parse("!model x and y"), None);
        assert_eq!(parse("!model x --colour red"), None);
        assert_eq!(parse("!model x --provider"), None);
        assert_eq!(parse("!fast"), Some(RoomCommand::Fast(None)));
        assert_eq!(
            parse("/fast on"),
            Some(RoomCommand::Fast(Some("on".into())))
        );
        assert_eq!(parse("!fast please now"), None);
        assert_eq!(parse("!fast lane"), None);
        assert!(HELP.contains("!fast"));
        assert!(MENU.iter().any(|(name, _)| *name == "fast"));
    }

    #[test]
    fn chat_parity_commands_parse_and_chatter_stays_chat() {
        assert_eq!(
            parse("!new Trip to Lisbon"),
            Some(RoomCommand::New(Some("Trip to Lisbon".into())))
        );
        assert_eq!(
            parse("/reset fresh start"),
            Some(RoomCommand::New(Some("fresh start".into())))
        );
        assert_eq!(
            parse("!q run the tests"),
            Some(RoomCommand::QueueAdd("run the tests".into()))
        );
        assert_eq!(parse("!q"), Some(RoomCommand::QueueList));
        assert_eq!(
            parse("!s use staging"),
            Some(RoomCommand::Steer("use staging".into()))
        );
        assert_eq!(parse("!s"), None, "nothing to steer with: chat");
        assert_eq!(parse("!insights 7"), Some(RoomCommand::Insights(Some(7))));
        assert_eq!(parse("!insights 0"), None);
        assert_eq!(parse("!insights for me"), None);
        assert_eq!(
            parse("!sessions all"),
            Some(RoomCommand::Sessions(Some("all".into())))
        );
        assert_eq!(
            parse("!sessions search lisbon trip"),
            Some(RoomCommand::Sessions(Some("search lisbon trip".into())))
        );
        assert_eq!(parse("!sessions search"), None, "words are needed");
        assert_eq!(parse("!busy"), Some(RoomCommand::Busy(None)));
        assert_eq!(
            parse("/busy Queue"),
            Some(RoomCommand::Busy(Some("queue".into())))
        );
        assert_eq!(parse("!busy day today"), None);
        assert_eq!(parse("!busy lately"), None);
        assert_eq!(parse("!footer"), Some(RoomCommand::Footer(None)));
        assert_eq!(parse("!footer on"), Some(RoomCommand::Footer(Some(true))));
        assert_eq!(parse("/footer off"), Some(RoomCommand::Footer(Some(false))));
        assert_eq!(parse("!footer please"), None);
        assert_eq!(parse("!reload-skills"), Some(RoomCommand::ReloadSkills));
        assert_eq!(parse("/reload_skills"), Some(RoomCommand::ReloadSkills));
        assert_eq!(parse("!reload-skills now please"), None);
        assert_eq!(parse("!skills"), Some(RoomCommand::Skills(String::new())));
        assert_eq!(
            parse("!skills list"),
            Some(RoomCommand::Skills(String::new()))
        );
        assert_eq!(
            parse("!skills search pdf tables"),
            Some(RoomCommand::Skills("search pdf tables".into()))
        );
        assert_eq!(
            parse("/skills show deploy"),
            Some(RoomCommand::Skills("show deploy".into()))
        );
        assert_eq!(parse("!skills are great"), None);
        assert_eq!(parse("!skills show"), None);
        assert_eq!(parse("!discard"), Some(RoomCommand::Discard));
        assert_eq!(parse("!discard that idea"), None);
        assert_eq!(
            parse("!model --once openrouter:x/y"),
            Some(RoomCommand::Model(Some("--once openrouter:x/y".into())))
        );
        for c in ["!busy", "!footer on"] {
            assert!(parse(c).unwrap().is_immediate(), "{c}");
        }
        for c in ["!reload-skills", "!skills", "!discard", "!new x"] {
            assert!(!parse(c).unwrap().is_immediate(), "{c}");
        }
        for name in ["busy", "footer", "skills", "discard"] {
            assert!(MENU.iter().any(|(n, _)| *n == name), "{name}");
            assert!(HELP.contains(&format!("!{name}")), "{name}");
        }
        assert!(MENU.iter().any(|(n, _)| *n == "reload_skills"));
        assert!(HELP.contains("!reload-skills"));
        assert!(help_for("model").unwrap().contains("--once"));
        // Telegram takes at most 100 menu entries, names of letters,
        // digits and underscores.
        assert!(MENU.len() <= 90);
        for (name, _) in MENU {
            assert!(
                name.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "{name}"
            );
        }
    }

    /// The command a help line starts with (`!new [title] — …` → `new`).
    fn first_command(line: &str) -> Option<&str> {
        let rest = line.strip_prefix('!')?;
        let end = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '<' || c == '>'))
            .unwrap_or(rest.len());
        Some(&rest[..end])
    }

    #[test]
    fn the_short_help_fits_one_message_and_every_command_has_its_details() {
        // One Telegram message holds 4096 characters, a Discord message
        // 2000: the short help stays inside both, with room to grow.
        let short = help("/");
        assert!(short.chars().count() <= 1600, "{}", short.chars().count());
        assert!(short.lines().count() <= 12, "one short line per topic");
        // Every command the short help names has its details, and every
        // detailed command is in the short help.
        for word in HELP.lines().skip(1).flat_map(str::split_whitespace) {
            let name = word
                .trim_start_matches('(')
                .trim_end_matches([')', ',', ';', ':']);
            let Some(name) = name.strip_prefix('!') else {
                continue;
            };
            if name == "help" || name.starts_with('<') {
                continue;
            }
            assert!(help_for(name).is_some(), "!help {name}");
        }
        for (title, words, lines) in TOPICS {
            assert!(HELP.contains(&format!("{title}: !")), "{title}");
            assert!(
                words.iter().any(|w| HELP.contains(w)),
                "{title}: a topic word in the short help"
            );
            for line in lines.iter().filter_map(|l| first_command(l)) {
                assert!(
                    HELP.contains(&format!("!{line}")),
                    "!{line} in the short help"
                );
            }
        }
    }

    #[test]
    fn help_names_one_command_or_a_topic() {
        assert_eq!(help_topic("!help"), None);
        assert_eq!(
            help_topic("/help /Reload_Skills"),
            Some("reload-skills".into())
        );
        assert_eq!(help_topic("!help model"), Some("model".into()));
        let personality = help_for("personality").unwrap();
        assert!(personality.starts_with("!personality ["), "{personality}");
        assert!(MENU.iter().any(|(n, _)| *n == "personality"));
        assert!(HELP.contains("!personality"));
        // One command: its line (or the line that names it), not the
        // ones that only start alike.
        let reload = help_for("reload-skills").unwrap();
        assert!(reload.contains("!reload-skills") && !reload.contains("!refine"));
        let steer = help_for("steer").unwrap();
        assert!(steer.starts_with("!steer <text>"), "{steer}");
        assert!(!steer.contains("!agents"), "{steer}");
        assert_eq!(help_for("s"), Some(steer.clone()));
        assert!(help_for("q").unwrap().starts_with("!queue"));
        assert!(help_for("cancel").unwrap().starts_with("!stop"));
        assert!(help_for("accept").unwrap().starts_with("!proposals"));
        assert!(help_for("!diff").unwrap().starts_with("!diff [--stat]"));
        // A topic: its title and every line under it.
        let work = help_for("work").unwrap();
        assert!(work.starts_with("While I work:\n"), "{work}");
        assert!(work.contains("!btw") && work.contains("!bg") && work.contains("!busy"));
        assert!(help_for("approvals").unwrap().contains("!yolo"));
        assert_eq!(help_for("nonsense"), None);
        let unknown = unknown_topic("/", "nonsense");
        assert!(unknown.starts_with("There is no command or topic “nonsense”."));
        assert!(unknown.contains("/new") && !unknown.contains("!new"));
        assert_eq!(parse("!help model"), Some(RoomCommand::Help));
    }
}
