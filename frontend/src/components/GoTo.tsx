import { useEffect } from "react";
import { goTo } from "../api/goTo";

export default function GoTo({ path }: { path: string }) {
  useEffect(() => goTo(path), [path]);
  return null;
}
