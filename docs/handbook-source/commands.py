code(r'''$candidate = "models/reproduction"
& $py -m ml.train --output $candidate --validation-only
Get-Content "$candidate/model-card.md"
& $py -m ml.heldout --release $candidate''')
p("Training saves the selected ensemble and all five combined classifiers. Run heldout after freezing the threshold. It checks the input fingerprint and writes one score per record. A previously evaluated release is protected against another held-out run.")
