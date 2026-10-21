# GraphShield Phase 3 — node-feature extraction and graph dataset construction.
# Sub-modules:
#   cfg_parser          : load + validate one CFG JSON into a clean ParsedGraph
#   structural_features : compute 12 topology-based features per node
#   text_features       : build per-node token strings + apply HashingVectorizer
#   fit_svd             : train-only TruncatedSVD fitting and persistence
#   extractor           : combine structural + SVD features → [N, 44] float32
