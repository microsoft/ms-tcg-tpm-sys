// This file defines any Vendor command IDs, and must also define the
// VENDOR_COMMAND_ARRAY_COUNT which is consumed by the CoreLibrary.

#ifndef _TPM_PROFILE_COMMAND_LIST_H_
#  error This file should be included only within TpmProfile_CommandList.h
#endif

#define CC_Vendor_TCG_Test NO

#define VENDOR_COMMAND_ARRAY_COUNT (0)

#define vendorCommandDispatch ((const VendorDispatchId[1]){{0}})
