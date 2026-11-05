# The MovieLens-100K archive. Its README forbids redistribution, so it is only
# ever used through the Nix store and nothing derived from it is committed.
{ pkgs }:

pkgs.fetchurl {
  url = "https://files.grouplens.org/datasets/movielens/ml-100k.zip";
  hash = "sha256-UNKpgsZphpN765/7Oqdu/pVb89XGt2H046fNcXxqMik=";
}
