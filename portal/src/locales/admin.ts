// The texts of the administration join the catalogue: imported first by
// Administration.svelte, for its effect.
import { addTexts } from "../i18n.svelte";
import { adminEn } from "./admin.en";
import { adminFr } from "./admin.fr";

addTexts(adminFr, adminEn);
