cmake_minimum_required ( VERSION 3.17 FATAL_ERROR )

set ( ROARINGBITMAP_GITHUB "https://github.com/RoaringBitmap/CRoaring/archive/refs/tags/v4.3.2.tar.gz" )
set ( ROARINGBITMAP_BUNDLE "${LIBS_BUNDLE}/roaring-v4.3.2.tar.gz" )
set ( ROARINGBITMAP_SRC_MD5 "9ad3047cd74e5a3562c30f7c8a606373" )

include ( update_bundle )

# Modified for StackBench on 2026-12-29. Keep the Debug install from overwriting RelWithDebInfo.
find_package ( roaring QUIET CONFIG )
if (TARGET roaring::roaring)
	diagst ( roaring::roaring "found ready (no need to build)" )
else ()
	select_nearest_url ( ROARINGBITMAP_PLACE roaring ${ROARINGBITMAP_BUNDLE} ${ROARINGBITMAP_GITHUB} )
	fetch_and_check ( roaring ${ROARINGBITMAP_PLACE} ${ROARINGBITMAP_SRC_MD5} ROARINGBITMAP_SRC )
	get_build ( ROARINGBITMAP_BUILD roaring )
	external_build ( roaring ROARINGBITMAP_SRC ROARINGBITMAP_BUILD CMAKE_DEBUG_POSTFIX=d
		ROARING_EXCEPTIONS=0 ROARING_USE_CPM=0 ENABLE_ROARING_TESTS=0 ROARING_DISABLE_AVX=1 ROARING_DISABLE_NEON=1 ROARING_DISABLE_AVX512=1 )
	find_package ( roaring REQUIRED CONFIG )
	diagst ( roaring::roaring "was built and saved" )
endif ()

# Without an exact Release match, CMake takes the first imported configuration (Debug).
get_target_property ( ROARING_CONFIGS roaring::roaring IMPORTED_CONFIGURATIONS )
if ( "RELWITHDEBINFO" IN_LIST ROARING_CONFIGS AND NOT "RELEASE" IN_LIST ROARING_CONFIGS )
	set_property ( TARGET roaring::roaring PROPERTY MAP_IMPORTED_CONFIG_RELEASE RelWithDebInfo )
endif ()
