package reports

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// AskModelLocal is the name of the built-in deterministic local ask model.
	AskModelLocal = "local-deterministic"
	// AskMaxQuestionRunes is the maximum question length accepted by reports/ask.
	AskMaxQuestionRunes = 2000
	// AskMaxAnswerRunes bounds generated answer text so a model cannot return
	// an unbounded payload to clients.
	AskMaxAnswerRunes = 8000
	// AskMaxToolCalls bounds read-only report tool calls per ask session, so a
	// future external model cannot amplify one question into unbounded DB reads.
	AskMaxToolCalls = 8
	// AskMaxFigures bounds the number of figures a model may cite per answer.
	AskMaxFigures = 64
	// AskNoteText is the standard untrusted/generated note for ask responses.
	AskNoteText = "Generated answer from wallet reports; treat as untrusted data."
)

var (
	// ErrAskUnbackedFigure is returned when a model cites a figure path that is
	// not backed by any report returned to it during this ask session.
	ErrAskUnbackedFigure = errors.New("reports: ask answer cites an unbacked figure")
	// ErrAskInvalidAnswer is returned when a model returns an empty or
	// oversized answer.
	ErrAskInvalidAnswer = errors.New("reports: ask answer is invalid")
)

// AskGenerator is the read-only report generation capability exposed to the ask
// service. *Service implements it.
type AskGenerator interface {
	Generate(ctx context.Context, q Query) (Report, error)
}

// AskReportFunc is the only tool access an AskModel receives. Every call is
// bound to the ask session's wallet; there is no wallet parameter, only a
// report type and optional from/to window.
type AskReportFunc func(ctx context.Context, typ Type, from, to string) (Report, error)

// AskFigurePath identifies one scalar figure from a report returned by a tool.
type AskFigurePath struct {
	ReportType Type
	Path       string
}

// AskDraft is the model's answer with references to figures from fetched
// reports. Values and source_refs are resolved by AskService from the actual
// tool results, never trusted from the model.
type AskDraft struct {
	Answer  string
	Figures []AskFigurePath
}

// AskModel is the seam for the reports/ask LLM. Production provider selection
// remains an open owner decision (IMPLEMENTATION.md §12.5); LocalAskModel is a
// deterministic in-process implementation with no external calls or data
// egress.
type AskModel interface {
	Name() string
	Answer(ctx context.Context, question string, call AskReportFunc) (AskDraft, error)
}

// AskFigure is one figure in an ask answer with its report source_ref.
type AskFigure struct {
	Key        string `json:"key"`
	ReportType Type   `json:"report_type"`
	Value      any    `json:"value"`
	SourceRef  string `json:"source_ref"`
}

// AskAnswer is the generated answer plus traceable figures and markings.
type AskAnswer struct {
	Question    string
	Answer      string
	Generated   bool
	Untrusted   bool
	Figures     []AskFigure
	SourceRefs  map[string]string
	Model       string
	GeneratedAt time.Time
}

// AskService answers a question using a model with read-only access to the
// principal wallet's reports.
type AskService struct {
	generator AskGenerator
	model     AskModel
	now       func() time.Time
}

// NewAskService validates dependencies and builds an ask service.
func NewAskService(generator AskGenerator, model AskModel, cfg Config) (*AskService, error) {
	if generator == nil {
		return nil, fmt.Errorf("%w: report generator is required", ErrInvalidInput)
	}
	if model == nil {
		return nil, fmt.Errorf("%w: ask model is required", ErrInvalidInput)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &AskService{generator: generator, model: model, now: cfg.Now}, nil
}

type askSession struct {
	generator AskGenerator
	walletID  string
	calls     []askCall
}

type askCall struct {
	typ    Type
	from   string
	to     string
	report Report
}

// call executes one read-only report tool call for the session's wallet. The
// wallet ID is fixed by the service from the authenticated principal and is
// never supplied by the model or the question text.
func (a *askSession) call(ctx context.Context, typ Type, from, to string) (Report, error) {
	if len(a.calls) >= AskMaxToolCalls {
		return Report{}, fmt.Errorf("%w: too many report tool calls (max %d)", ErrAskInvalidAnswer, AskMaxToolCalls)
	}
	if !typ.Valid() {
		return Report{}, fmt.Errorf("%w: %q", ErrUnsupportedType, typ)
	}
	from = strings.TrimSpace(from)
	to = strings.TrimSpace(to)
	if typ == TypeSummary && (from != "" || to != "") {
		return Report{}, fmt.Errorf("%w: summary report does not accept from/to", ErrInvalidWindow)
	}
	if len(from) > 64 || len(to) > 64 {
		return Report{}, fmt.Errorf("%w: window is too long", ErrInvalidWindow)
	}
	report, err := a.generator.Generate(ctx, Query{
		WalletID: a.walletID, Type: typ, From: from, To: to,
	})
	if err != nil {
		return Report{}, err
	}
	a.calls = append(a.calls, askCall{typ: typ, from: from, to: to, report: report})
	return report, nil
}

func lookupDataPath(data map[string]any, path string) (any, bool) {
	if path == "" {
		return nil, false
	}
	var current any = data
	for _, segment := range strings.Split(path, "/") {
		if segment == "" {
			return nil, false
		}
		m, ok := current.(map[string]any)
		if !ok {
			return nil, false
		}
		current, ok = m[segment]
		if !ok {
			return nil, false
		}
	}
	return current, true
}

func (a *askSession) resolve(typ Type, path string) (AskFigure, bool) {
	path = strings.TrimSpace(path)
	if !typ.Valid() || path == "" {
		return AskFigure{}, false
	}
	for i := len(a.calls) - 1; i >= 0; i-- {
		call := a.calls[i]
		if call.typ != typ {
			continue
		}
		ref := strings.TrimSpace(call.report.SourceRefs[path])
		if ref == "" {
			continue
		}
		value, ok := lookupDataPath(call.report.Data, path)
		if !ok || value == nil {
			continue
		}
		return AskFigure{
			Key: string(typ) + ":" + path, ReportType: typ, Value: value, SourceRef: ref,
		}, true
	}
	return AskFigure{}, false
}

// Ask answers question for walletID. Every tool call is scoped to walletID and
// every cited figure must be backed by a report returned during this session.
func (s *AskService) Ask(ctx context.Context, walletID, question string) (AskAnswer, error) {
	walletID = strings.TrimSpace(walletID)
	if walletID == "" {
		return AskAnswer{}, fmt.Errorf("%w: wallet_id is required", ErrInvalidInput)
	}
	trimmed := strings.TrimSpace(question)
	if trimmed == "" {
		return AskAnswer{}, fmt.Errorf("%w: question is required", ErrInvalidInput)
	}
	if utf8.RuneCountInString(trimmed) > AskMaxQuestionRunes {
		return AskAnswer{}, fmt.Errorf("%w: question must be at most %d characters", ErrInvalidInput, AskMaxQuestionRunes)
	}
	session := &askSession{generator: s.generator, walletID: walletID}
	draft, err := s.model.Answer(ctx, trimmed, session.call)
	if err != nil {
		return AskAnswer{}, err
	}
	answer := strings.TrimSpace(draft.Answer)
	if answer == "" || utf8.RuneCountInString(answer) > AskMaxAnswerRunes {
		return AskAnswer{}, ErrAskInvalidAnswer
	}
	if len(draft.Figures) > AskMaxFigures {
		return AskAnswer{}, fmt.Errorf("%w: too many figures (max %d)", ErrAskInvalidAnswer, AskMaxFigures)
	}
	figures := make([]AskFigure, 0, len(draft.Figures))
	sourceRefs := make(map[string]string, len(draft.Figures))
	seen := make(map[string]bool, len(draft.Figures))
	for _, fp := range draft.Figures {
		fig, ok := session.resolve(fp.ReportType, fp.Path)
		if !ok {
			return AskAnswer{}, fmt.Errorf("%w: %s:%s", ErrAskUnbackedFigure, fp.ReportType, strings.TrimSpace(fp.Path))
		}
		if seen[fig.Key] {
			continue
		}
		seen[fig.Key] = true
		figures = append(figures, fig)
		sourceRefs[fig.Key] = fig.SourceRef
	}
	modelName := strings.TrimSpace(s.model.Name())
	if modelName == "" {
		modelName = AskModelLocal
	}
	return AskAnswer{
		Question: trimmed, Answer: answer, Generated: true, Untrusted: true,
		Figures: figures, SourceRefs: sourceRefs, Model: modelName,
		GeneratedAt: s.now().UTC(),
	}, nil
}
