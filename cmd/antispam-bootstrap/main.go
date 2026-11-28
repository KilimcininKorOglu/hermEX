// Command antispam-bootstrap trains a Bayesian spam model from a labeled corpus
// and writes it as JSON. Point it at directories of spam and ham message files
// (e.g. the SpamAssassin public corpus) to produce the model hermEX embeds as its
// cold-start floor, or that an operator drops into data_dir as antispam-model.json.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"os"

	"hermex/internal/antispam"
	"hermex/internal/atomicfile"
)

func main() {
	spamDir := flag.String("spam", "", "directory of spam message files")
	hamDir := flag.String("ham", "", "directory of ham (non-spam) message files")
	out := flag.String("out", "", "output model JSON path (default stdout)")
	flag.Parse()

	ns, nh, err := trainAndSave(*spamDir, *hamDir, *out)
	if err != nil {
		log.Fatalf("antispam-bootstrap: %v", err)
	}
	log.Printf("antispam-bootstrap: trained on %d spam + %d ham messages", ns, nh)
}

// validateFlags ensures both spam and ham directories are specified.
func validateFlags(spamDir, hamDir string) error {
	if spamDir == "" || hamDir == "" {
		return errors.New("both -spam and -ham directories are required")
	}
	return nil
}

// trainAndSave trains a BayesModel from the given spam and ham directories and writes
// the serialized model to outPath (or stdout if outPath is empty).
func trainAndSave(spamDir, hamDir, outPath string) (int, int, error) {
	if err := validateFlags(spamDir, hamDir); err != nil {
		return 0, 0, err
	}
	model := antispam.NewBayesModel()
	ns, err := antispam.TrainFromDir(model, spamDir, true)
	if err != nil {
		return 0, 0, fmt.Errorf("spam corpus: %w", err)
	}
	nh, err := antispam.TrainFromDir(model, hamDir, false)
	if err != nil {
		return 0, 0, fmt.Errorf("ham corpus: %w", err)
	}

	save := func() error { return model.Save(os.Stdout) }
	if outPath != "" {
		save = func() error { return atomicfile.WriteFunc(outPath, 0o644, model.Save) }
	}
	if err := save(); err != nil {
		return 0, 0, fmt.Errorf("write model: %w", err)
	}
	return ns, nh, nil
}
