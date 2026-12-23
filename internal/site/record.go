// The Go form of the files that describe one vulnerability (/v1/<ID>.json) and
// the site itself (/status.json).

package site

import "time"

// Record is a full record, /v1/<ID>.json. Fields this program does not use
// are left out. The format: https://cve.cat/feeds/#schema-record
//
// Labels and other fixed sets of words are plain strings on purpose: cve.cat
// adds values to them within v1.
type Record struct {
	ID          string   `json:"id"` // CVE ID, or another where there is no CVE
	Title       string   `json:"title"`
	Description string   `json:"description"` // in the words of the CVE record or advisory
	State       string   `json:"state"`       // "REJECTED" when the ID was withdrawn
	Assigner    string   `json:"assigner"`    // who assigned the ID
	Published   string   `json:"published"`
	Modified    string   `json:"modified"`
	Aliases     []string `json:"aliases"` // other IDs for the same vulnerability
	CWEs        []string `json:"cwes"`
	// Technical severity, per CVSS. This and all pointers below are nil when
	// the source has nothing on the vulnerability, which differs from a score
	// of 0.
	CVSS *struct {
		Score    float64 `json:"score"`
		Severity string  `json:"severity"`
		Version  string  `json:"version"`
		Vector   string  `json:"vector"`
	} `json:"cvss"`
	// FIRST's estimate of the chance of exploitation within 30 days, 0 to 1.
	EPSS *struct {
		Score      float64  `json:"score"`
		Percentile *float64 `json:"percentile"`
		Date       string   `json:"date"`
	} `json:"epss"`
	// cve.cat's score of 0 to 100 and its label, from exploitation evidence.
	// The label is empty while nobody reports exploitation.
	Risk *struct {
		Score int    `json:"score"`
		Label string `json:"label"`
	} `json:"risk"`
	// The entry in CISA's list of known exploited vulnerabilities.
	KEV *struct {
		DateAdded      string `json:"date_added"`
		DueDate        string `json:"due_date"`
		RansomwareUse  string `json:"known_ransomware_use"` // "Known" or "Unknown"
		RequiredAction string `json:"required_action"`
	} `json:"kev"`
	// The other lists of known exploited vulnerabilities.
	Catalogs *struct {
		EUKEV *struct {
			DateAdded string `json:"date_added"`
		} `json:"eu_kev"`
		VulnCheckKEV *struct {
			DateAdded  string `json:"date_added"`
			Ransomware bool   `json:"ransomware"`
		} `json:"vulncheck_kev"`
	} `json:"catalogs"`
	// Who reports exploitation, and since when. The show command has their
	// names.
	Exploited *struct {
		Since   string   `json:"since"`
		Sources []string `json:"sources"`
	} `json:"exploited"`
	// CISA's assessment for deciding how fast to act.
	SSVC *struct {
		Exploitation    string `json:"exploitation"`
		Automatable     string `json:"automatable"`
		TechnicalImpact string `json:"technical_impact"`
	} `json:"ssvc"`
	// Products and version ranges in words, to read and not to compare.
	Affected []struct {
		Vendor   string   `json:"vendor"`
		Product  string   `json:"product"`
		Package  string   `json:"package"`
		Versions []string `json:"versions"`
	} `json:"affected"`
	References []struct {
		URL  string   `json:"url"`
		Tags []string `json:"tags"`
	} `json:"references"`
	// Public exploit code, by where it was found.
	Exploits *struct {
		Metasploit *struct {
			FirstSeen string `json:"first_seen"`
			Modules   []struct {
				Rank string `json:"rank"`
			} `json:"modules"`
		} `json:"metasploit"`
		ExploitDB *struct {
			FirstSeen string `json:"first_seen"`
			Count     int    `json:"count"`
		} `json:"exploitdb"`
		Nuclei *struct {
			FirstSeen string     `json:"first_seen"`
			Templates []struct{} `json:"templates"`
		} `json:"nuclei"`
		GitHub *struct {
			FirstSeen string `json:"first_seen"`
			Repos     int    `json:"repos"`
		} `json:"poc_github"`
	} `json:"exploits"`
	// Rules that detect exploitation: network signatures and log searches.
	Detections *struct {
		ETOpen *struct {
			Since      string `json:"since"`
			Signatures []struct {
				SID int `json:"sid"`
			} `json:"signatures"`
		} `json:"et_open"`
		Sigma *struct {
			Since string `json:"since"`
			Rules []struct {
				Title  string `json:"title"`
				Author string `json:"author"`
				URL    string `json:"url"`
			} `json:"rules"`
		} `json:"sigma"`
	} `json:"detections"`
	Writeup *Writeup `json:"writeup"` // the reviewed summary; nil for most records

	// JSON is the record exactly as cve.cat serves it.
	JSON []byte `json:"-"`
	// PageURL is the record's page on cve.cat.
	PageURL string `json:"-"`
	// CheckedAt is when cve.cat last confirmed this content.
	CheckedAt time.Time `json:"-"`
}

// Writeup is a reviewed summary. Its texts are lists of statements, each with
// the numbers of the Sources it rests on.
type Writeup struct {
	Revision     int         `json:"revision"`
	Rating       string      `json:"bucket"` // cve.cat's judgment, not CVSS
	Headline     string      `json:"headline"`
	ReviewedAt   string      `json:"reviewed_at"`
	RatingNote   string      `json:"rating_note"` // why it got that rating
	TLDR         Statement   `json:"tldr"`
	BlastRadius  []Statement `json:"blast_radius"` // who is exposed
	Exploitation Statement   `json:"exploitation"`
	Remediation  []Statement `json:"remediation"`
	Workarounds  []Statement `json:"workarounds"`
	Detection    []Statement `json:"detection"`
	Sources      []struct {
		N     int    `json:"n"`
		Title string `json:"title"`
		URL   string `json:"url"`
	} `json:"sources"`
}

// Statement is one statement of a summary and the numbers of its sources.
type Statement struct {
	Text    string `json:"text"`
	Sources []int  `json:"sources"`
}

// Ransomware reports known use in ransomware campaigns, per CISA KEV or
// VulnCheck KEV. Either is enough.
func (r *Record) Ransomware() bool {
	return r.KEV != nil && r.KEV.RansomwareUse == "Known" ||
		r.Catalogs != nil && r.Catalogs.VulnCheckKEV != nil && r.Catalogs.VulnCheckKEV.Ransomware
}

// Status is /status.json: how fresh and how large the site's data is.
type Status struct {
	GeneratedAt     time.Time `json:"generated_at"`    // when the site was last built
	Vulnerabilities int       `json:"vulnerabilities"` // records in all
	Summaries       int       `json:"summaries"`       // those with a reviewed summary
	// The data sources by name. LastOK is nil if one never worked, and
	// LastError is nil after a success.
	Collectors map[string]struct {
		LastOK    *time.Time `json:"last_ok"`
		LastError *string    `json:"last_error"`
	} `json:"collectors"`
}
