# Trademark and conformance policy

Within the terms of each license, anyone may copy the ipso code, change it and build on it, and anyone may write a new implementation of it. This policy covers what the licenses leave out: the ipso name, the ipso logo, and the claim that software conforms to the EDR format. It lets people tell the ipso project's software from someone else's, and trust a claim of EDR conformance.

## The marks and their status

- The marks are the name **ipso**, in any capitalization, and the **ipso logo**, which includes the ipso wordmark.
- Luca Bertelli, who maintains the ipso project, holds them.
- On 8 December 2026 neither mark is registered in any country, and no application to register them has been filed. Do not use the ® symbol with them. This file will say so when an application is filed or a registration is granted.
- The licenses of the ipso repositories (Apache-2.0, MPL-2.0, FSL-1.1-ALv2 and CC-BY-4.0) grant no right to use the marks, beyond describing where the work comes from and reproducing its notices. This policy and written permission from the holder are the only other grants.

This policy does not cover:

- **EDR** and **Engineering Decision Record**, which name an open format. They are not claimed as marks, and anyone may use them to describe the format. Only the conformance claim below has rules.
- The Latin word ipso in its ordinary sense, as in "ipso facto", when it does not refer to this software.

## Uses that need no permission

- Refer to ipso accurately, in articles, talks, courses, books, reviews, comparisons and documentation.
- Say that your product works with, integrates with or is compatible with ipso, when that is true.
- Name an integration or a plugin in the form "X for ipso", where X is your own name, for example "Acme exporter for ipso", as long as nothing suggests that the ipso project made it.
- Distribute an official ipso release under the name ipso. This also covers a package built from the source of an official release with only the changes needed to build, install or run it on a platform. Say who made the package. Such a package is not an official release, and the ipso project has not signed it. Official CLI and server releases verify as [SECURITY.md](SECURITY.md#verifying-releases-and-accessing-sboms) describes, and such a package does not.

## Forks, modified versions and reimplementations

You may fork ipso or change it within the terms of its license, and anyone may write a new implementation of it. Whether a person or an AI agent wrote the code, the result is not ipso, and it must not use the marks as its own.

- Give it a name that is not ipso and is not confusingly similar to ipso. For a fork, a modified version or a reimplementation, a name that adds a prefix or a suffix to ipso, such as "OpenIpso", "ipso-ce" or "Ipso2", is confusingly similar. This applies to the product name, the binary or command name, the package name and the container image name.
- Remove the ipso logo.
- You may say in its description, not in its name, that it is "based on ipso", "a fork of ipso" or "compatible with ipso", when that is true.
- Do not say or suggest that the ipso project made, endorses, certifies or supports it.
- You may keep technical identifiers that compatibility needs, such as reading the `.ipso/` directory or the `IPSO_` environment variables. The command name is not such an identifier.
- Keep the copyright and license notices that the license requires. Keeping them is not a use of the marks.

A package that the section above allows is not a modified version under this rule. A modified version that you use only inside your organization, and do not distribute or offer as a service, may keep the name.

A hosted service follows the same rules. A service that runs an official ipso release may say that it runs ipso, when the license of that release allows the service, and it must not use ipso as its own name.

## The logo

Use the ipso logo only to refer to the ipso project, for example next to a link to it, and only in the form the project uses, with no change of shape, color or proportion. Do not use it as the logo of your product, service or company. Any other use, including merchandise, needs written permission.

## Domains, accounts and package names

Do not register a domain, a GitHub organization, a social media account or a package name that uses ipso in a way that suggests it belongs to the ipso project, such as `ipso-cloud.example` or `@ipso_official`. A package named in the "X for ipso" form above is fine.

## The EDR conformance claim

EDR is an open format, and anyone may implement it without asking. A statement that software conforms to EDR is a conformance claim, whatever its wording: "EDR conformant", "EDR compliant", "conforms to EDR" and the like. Make a conformance claim only when all of these are true:

1. **It names a stable version**, for example "EDR 1.2.0 conformant". Stable versions are 1.0.0 and later. Draft versions 0.1.0 and 0.2.0 cannot be claimed.
2. **The software passes the conformance suite of that version.** Section 3 of the specification of that version, `spec/edr-vX.Y.md` in [`ipsofacto-io/edr-spec`](https://github.com/ipsofacto-io/edr-spec), defines the suite: the software accepts every positive fixture, and rejects every negative fixture with the reason code in its `.expect` file. Use the files at the git tag `vX.Y.Z` of that repository, for example [`v1.2.0`](https://github.com/ipsofacto-io/edr-spec/tree/v1.2.0). Each tag is signed, and GitHub marks it Verified against the key of the maintainer's account.
3. **Anyone can repeat the run.** Publish the command or the CI job that runs the suite, the version of your software it ran on, and the commit that the tag pointed to.

The claim belongs to the version of your software that passed. If a later version fails the suite, remove the claim from that version or fix the software. A claim for one EDR version says nothing about a later EDR version.

Software that only writes EDR records may say that it writes EDR 1.2.0 records, or records of another stable version, when every record it writes is valid at that version. That is a statement about its output, not a conformance claim.

The ipso project does not test, certify or list implementations. Do not call software "EDR certified" or "approved by ipso".

This rule refers to the EDR format suite in `edr-spec`. The cross-engine conformance suite in the `ipso` repository tests ipso's own check compilers, and it is not an EDR conformance suite.

## Questions and permission

Ask questions about this policy, or ask for permission for a use it does not allow, in [GitHub Discussions in ipso](https://github.com/ipsofacto-io/ipso/discussions). Questions about the EDR format itself go to the [edr-spec discussions](https://github.com/ipsofacto-io/edr-spec/discussions).

## Changes to this policy

The policy changes through pull requests to this repository, and its git history records each version. When the registration status changes, this file changes with it.

The structure of this policy follows the [Model Trademark Guidelines](https://static.fsf.org/nosvn/licensing/2020/ModelTrademarkGuidelinesv1.0.pdf). Its text is written for ipso.
