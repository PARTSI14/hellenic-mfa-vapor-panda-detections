/*
   BLOODALCHEMY (VAPOR PANDA) - hunting rules
   Author: Stelios Partsinevelos
   Date:   2026-12-02
   Source: CrowdStrike, "VAPOR PANDA Uses AI-Driven ARTEX to Scale a Global Espionage Campaign" (Oct 2026)
   Notes:  Hunting quality. The development path string was reported by CrowdStrike; validate on your
           own samples before using in blocking mode.
*/

import "hash"

rule VAPOR_PANDA_BLOODALCHEMY_DevPath
{
    meta:
        description = "BLOODALCHEMY loader/payload containing the reported development path"
        reference   = "https://www.crowdstrike.com/en-us/blog/vapor-panda-uses-artex-to-scale-global-campaign/"
        tlp         = "CLEAR"
    strings:
        $p1 = "ProjectX\\Merman_New" ascii wide nocase
        $p2 = "Merman_New\\" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and any of them
}

rule VAPOR_PANDA_BLOODALCHEMY_Loader_Pair
{
    meta:
        description = "PE referencing the BLOODALCHEMY encrypted payload file name (graphics-hook_config.bin)"
        tlp         = "CLEAR"
    strings:
        $cfg = "graphics-hook_config.bin" ascii wide nocase
        $dll = "graphics-hook-filter64" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 20MB and $cfg and $dll
}

rule VAPOR_PANDA_BLOODALCHEMY_KnownHashes
{
    meta:
        description = "Exact SHA-256 matches for the published BLOODALCHEMY set"
        tlp         = "CLEAR"
    condition:
        hash.sha256(0, filesize) == "49fe70419fd19b81ca8d730a6ef7c1ec71b681d60b390761070d42686c7d2068" or
        hash.sha256(0, filesize) == "3fb5a9fb3e2cb1d6208966bd4e55d10282d19c7250d827efa560463d60a12ee4" or
        hash.sha256(0, filesize) == "364251838edfcf5ef1107fa692da3c5bd9a540482449f645992830134bf807ab"
}
