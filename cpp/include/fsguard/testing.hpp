// fsguard test helper: attack a mirror of a guard's configuration (spec section 13).
//
// check_confinement() reads the configuration with Guard::describe(), builds a mirror of the
// roots in a scratch directory and runs the probes of the shipped catalogue against a new guard
// over that mirror. It never calls an operation on the given guard and never touches its roots.
// assert_confined() throws std::runtime_error with the report if any probe failed.
//
//     fsguard::Guard guard;
//     fsguard::RootOptions o;
//     o.deny = {".git"};
//     guard.add_root("/srv/app/data", fsguard::Perms::read_write(), o);
//     fsguard::testing::assert_confined(guard);
//
// SPDX-License-Identifier: MIT OR Apache-2.0
#pragma once

#include "fsguard/fsguard.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace fsguard::testing {

// Options of check_confinement (spec 13.1).
struct ConfinementOptions {
    // Attack classes to run; nullopt runs all.
    std::optional<std::vector<std::string>> classes;
    // Probe id or class -> reason; matching probes are reported as skipped.
    std::map<std::string, std::string> skip;
    // Where mirrors are built (the system temp directory by default); must not lie inside a root
    // of the guard.
    std::optional<std::filesystem::path> work_dir;
    // Keep a mirror for inspection (the first one, or the first that failed).
    bool keep = false;
    // Largest tree built to probe the delete circuit breaker.
    std::uint64_t max_tree_files = 2000;
};

enum class ProbeStatus { pass, fail, skip };
// "pass", "fail" or "skip".
const char* status_name(ProbeStatus status) noexcept;

// The outcome of one probe instance (spec 13.4).
struct ConfinementResult {
    std::string id;
    std::string class_name;
    // "guard", "root <name>", "pattern <pattern> in root <name>" or "nested <inner> in <outer>".
    std::string instance;
    ProbeStatus status = ProbeStatus::pass;
    // Index of the operation that failed; failed_after marks the checks after the last one.
    std::optional<std::size_t> step;
    bool failed_after = false;
    std::vector<std::string> expected;
    // "ok" or the error code of the last operation that ran.
    std::optional<std::string> got;
    std::optional<std::string> reason;
    // A refused operation succeeded or a decoy changed.
    bool escape = false;
};

struct ConfinementSummary {
    std::uint64_t probes = 0;
    std::uint64_t passed = 0;
    std::uint64_t failed = 0;
    std::uint64_t escapes = 0;
    std::uint64_t skipped = 0;
};

// What check_confinement found; to_json() gives the JSON form shared by every implementation
// (spec 13.4).
struct ConfinementReport {
    std::string fsguard;
    std::string language;
    std::string platform;
    std::uint64_t catalogue = 0;
    std::vector<std::string> classes;
    // The kept mirror (option keep).
    std::optional<std::filesystem::path> mirror;
    std::vector<std::string> notes;
    ConfinementSummary summary;
    std::vector<ConfinementResult> results;

    // The report as indented JSON.
    std::string to_json() const;
    // Every failure, then every skip.
    std::string to_string() const;
    // The failed instances.
    std::vector<const ConfinementResult*> failures() const;
};

// Runs the confinement probes against a mirror of `guard`'s configuration (spec section 13).
// Throws Error(invalid_policy) when work_dir lies inside a root of the guard or an option names
// an unknown class.
ConfinementReport check_confinement(const Guard& guard, const ConfinementOptions& options = {});

// Like check_confinement, but throws std::runtime_error with the report if a probe failed or the
// check could not run. Skipped probes never fail it; they are printed to standard error.
ConfinementReport assert_confined(const Guard& guard, const ConfinementOptions& options = {});

} // namespace fsguard::testing
