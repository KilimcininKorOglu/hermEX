// Command antispam-bootstrap trains a Bayesian spam model from a labeled corpus
// and writes it as JSON. Point it at directories of spam and ham message files
// (e.g. the SpamAssassin public corpus) to produce the model hermEX embeds as its
// cold-start floor, or that an operator drops into data_dir as antispam-model.json.
package main

import (
	"bytes"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"hermex/internal/antispam"
	"hermex/internal/atomicfile"
	"hermex/internal/config"
	"hermex/internal/directory"
)

func main() {
	spamDir := flag.String("spam", "", "directory of spam message files")
	hamDir := flag.String("ham", "", "directory of ham (non-spam) message files")
	out := flag.String("out", "", "output model JSON path (default stdout)")
	cfgPath := flag.String("config", "", "optional hermEX config.json path to save model directly in MariaDB")
	flag.Parse()

	ns, nh, err := trainAndSaveWithConfig(*spamDir, *hamDir, *out, *cfgPath)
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

// trainAndSave preserves the 3-argument helper used by tests.
func trainAndSave(spamDir, hamDir, outPath string) (int, int, error) {
	return trainAndSaveWithConfig(spamDir, hamDir, outPath, "")
}

// trainAndSaveWithConfig trains a BayesModel from spam and ham directories and
// writes the serialized model to MariaDB (when cfgPath is set), outPath, or stdout.
func trainAndSaveWithConfig(spamDir, hamDir, outPath, cfgPath string) (int, int, error) {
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
	if cfgPath != "" {
		if err := saveBootstrapToMariaDB(cfgPath, model); err != nil {
			return 0, 0, err
		}
		if outPath == "" {
			return ns, nh, nil
		}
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

func saveBootstrapToMariaDB(cfgPath string, model *antispam.BayesModel) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	db, err := sql.Open("mysql", cfg.DatabaseDSN)
	if err != nil {
		return fmt.Errorf("open directory: %w", err)
	}
	defer func() {
		if cerr := db.Close(); cerr != nil {
			log.Printf("antispam-bootstrap: close db: %v", cerr)
		}
	}()
	dir := directory.NewSQL(db)
	if err := dir.EnsureSchema(); err != nil {
		return fmt.Errorf("ensure schema: %w", err)
	}
	var buf bytes.Buffer
	if err := model.Save(&buf); err != nil {
		return fmt.Errorf("encode model: %w", err)
	}
	if _, err := dir.SaveAntispamArtifact(directory.AntispamArtifactBayesModel, buf.Bytes(), time.Now().Unix()); err != nil {
		return fmt.Errorf("save model to MariaDB: %w", err)
	}
	return nil
}
