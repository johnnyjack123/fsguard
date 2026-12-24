/// Confinement checks for tests (spec section 13): attack a mirror of a guard's configuration
/// and report every way out that the guard let through.
library;

export 'src/confinement.dart'
    show
        CatalogueError,
        ConfinementError,
        ConfinementReport,
        ConfinementResult,
        ConfinementSummary,
        assertConfined,
        checkConfinement;
