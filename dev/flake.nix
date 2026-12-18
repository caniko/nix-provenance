{
  description = "Deployment and VM-test inputs for nix-provenance";
  inputs = {
    # Keep the site builder on the package set it was qualified with.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    plinth = {
      url = "github:caniko/plinth/e9951aeb17ce50b92b4e50a5abe4c25516c86060";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    # Also exercise Windmill 1.839.0, whose password table the tenant writes.
    nixpkgs-windmill.url = "github:NixOS/nixpkgs/02c087f3fe673c9e317f206a627cb6b910336dbe";
  };
  outputs = _: {};
}
