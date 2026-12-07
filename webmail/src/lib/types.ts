// Mirrors docs/WEBMAIL.md (API section).
export type Addr = { name: string | null; email: string };
export type Special = 'inbox' | 'sent' | 'drafts' | 'junk' | 'trash' | 'archive' | null;
export type Folder = {
	path: string;
	name: string;
	parent: string | null;
	delimiter: string;
	special: Special;
	unread: number;
	total: number;
	subscribed: boolean;
	/** false: a container (\Noselect), shown as a tree header only */
	selectable: boolean;
};
export type MessageSummary = {
	uid: number;
	folder: string;
	from: Addr | null;
	to: Addr[];
	subject: string;
	preview: string;
	date: number;
	size: number;
	seen: boolean;
	flagged: boolean;
	answered: boolean;
	forwarded: boolean;
	has_attachments: boolean;
	thread_count?: number;
	thread_uids?: number[];
};
export type Attachment = { part: string; filename: string; mime: string; size: number; inline: boolean; cid: string | null };
export type Message = MessageSummary & {
	message_id: string | null;
	in_reply_to: string | null;
	references: string[];
	cc: Addr[];
	bcc: Addr[];
	reply_to: Addr[];
	html: string | null;
	text: string | null;
	attachments: Attachment[];
	remote_images: number;
	images_allowed: boolean;
	list_unsubscribe: string | null;
	auth: { spf: string | null; dkim: string | null; dmarc: string | null };
	spam_score: number | null;
	read_receipt_to: string | null;
	thread: MessageSummary[];
};
export type Compose = {
	identity_id?: number;
	to: Addr[];
	cc: Addr[];
	bcc: Addr[];
	subject: string;
	html: string;
	text?: string;
	attachments: string[];
	forward_attachments?: { folder: string; uid: number; part: string }[];
	in_reply_to?: { folder: string; uid: number };
	forward_of?: { folder: string; uid: number };
	draft_uid?: number;
	priority?: 'high' | 'normal' | 'low';
	read_receipt?: boolean;
};
export type Contact = {
	id: number;
	name: string;
	emails: string[];
	phones: string[];
	org: string | null;
	note: string | null;
	groups: number[];
	created_at: number;
};
export type ContactGroup = { id: number; name: string; members: number[] };
export type Identity = {
	id: number;
	name: string;
	email: string;
	reply_to: string | null;
	signature_html: string;
	is_default: boolean;
};
export type Settings = {
	language: 'id' | 'en';
	theme: 'system' | 'light' | 'dark';
	density: 'comfortable' | 'compact';
	reading_pane: 'right' | 'bottom' | 'off';
	threads: boolean;
	page_size: 25 | 50 | 100;
	mark_read_after_s: number;
	remote_images: 'ask' | 'contacts' | 'always';
	compose_format: 'html' | 'text';
	undo_send_s: 0 | 5 | 10;
	signature_on_reply: boolean;
	notifications: boolean;
};
export type Session = {
	email: string;
	name: string;
	capabilities: { sieve: boolean; thread: boolean; idle: boolean };
	settings: Settings;
	quota: { used_kb: number; limit_kb: number } | null;
};
export type FilterCondition = {
	field: 'from' | 'to' | 'cc' | 'subject' | 'body' | 'size' | 'header';
	header?: string;
	op: 'contains' | 'not_contains' | 'is' | 'matches' | 'over' | 'under';
	value: string;
};
export type FilterAction = {
	type: 'move' | 'copy' | 'mark_read' | 'flag' | 'forward' | 'redirect_copy' | 'discard' | 'reject' | 'stop';
	value?: string;
};
export type FilterRule = {
	id: string;
	name: string;
	enabled: boolean;
	match: 'all' | 'any';
	conditions: FilterCondition[];
	actions: FilterAction[];
};
export type Filters = { supported: boolean; rules: FilterRule[]; foreign_script: string | null };
export type Vacation = {
	enabled: boolean;
	subject: string;
	body: string;
	start: string | null;
	end: string | null;
	days: number;
	addresses: string[];
};
export type SessionRow = { id: string; current: boolean; ip: string; user_agent: string; created_at: number; last_seen: number };
export type Suggestion = { name: string | null; email: string; source: 'contact' | 'collected' };
export type ListResult = { total: number; page: number; items: MessageSummary[] };
/** An attachment kept from an existing message (forward / draft), with its source. */
export type KeptAttachment = Attachment & { folder: string; uid: number };
export type Upload = { id: string; filename: string; size: number; mime: string };

export const DEFAULT_SETTINGS: Settings = {
	language: 'id',
	theme: 'system',
	density: 'comfortable',
	reading_pane: 'right',
	threads: true,
	page_size: 50,
	mark_read_after_s: 0,
	remote_images: 'ask',
	compose_format: 'html',
	undo_send_s: 5,
	signature_on_reply: true,
	notifications: false
};
