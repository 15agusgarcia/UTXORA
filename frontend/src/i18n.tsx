// The app is in English. Text goes through `tr` so that a long sentence can be
// written across several lines in the source (whitespace is normalised) and so
// that `{name}` placeholders are filled in.

import { createContext, useCallback, useContext, type ReactNode } from "react";

const norm = (s: string) => s.replace(/\s+/g, " ").trim();

type Vars = Record<string, string | number>;
type Tr = (text: string, vars?: Vars) => string;

const translate: Tr = (text, vars) => {
  let s = norm(text);
  for (const [k, v] of Object.entries(vars ?? {})) s = s.split(`{${k}}`).join(String(v));
  return s;
};

const TrContext = createContext<{ tr: Tr }>({ tr: translate });

export function LangProvider({ children }: { children: ReactNode }) {
  const tr = useCallback<Tr>(translate, []);
  return <TrContext.Provider value={{ tr }}>{children}</TrContext.Provider>;
}

export const useLang = () => useContext(TrContext);
export const useT = () => useContext(TrContext).tr;
