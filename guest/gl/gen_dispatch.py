#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Writes glengine.c's dispatch.inc: a function for each entry of OpenGL.framework's dispatch table.

    gen_dispatch.py <OpenGL.framework/Headers> <out> [<Khronos's headers>]

The SDK's gliDispatch.h has the table (an entry's place, type and arguments) and its CGLMacro.h which
OpenGL function each entry is. Each function written makes its context Mesa's current one and calls
Mesa's function of that name. Neither header nor what is made of them is kept in the repository.

With Khronos's headers (Mesa's include/) it writes glengine_es.c's: iOS's table is macOS's with ES below in
the middle, and those headers have the arguments of OpenGL ES's functions.
"""
import re
import sys

headers, out, *khronos = sys.argv[1:]

# The entries iOS's table has besides, from ES_AT on: each function OpenGLES.framework exports reads its own.
ES_AT = 968
ES = """AlphaFuncx ClearColorx ClearDepthx ClipPlanef ClipPlanex Color4x DepthRangex Fogx Fogxv Frustumf Frustumx
GetClipPlanef GetClipPlanex GetFixedv GetLightxv GetMaterialxv GetTexEnvxv GetTexParameterxv LightModelx
LightModelxv Lightx Lightxv LineWidthx LoadMatrixx Materialx Materialxv MultMatrixx Normal3x Orthof Orthox
PointSizex PolygonOffsetx Rotatex Scalex TexEnvx TexEnvxv TexParameterx TexParameterxv Translatex MultiTexCoord4x
SampleCoveragex PointParameterx PointParameterxv CurrentPaletteMatrixOES LoadPaletteFromModelViewMatrixOES
MatrixIndexPointerOES WeightPointerOES DrawTexsOES DrawTexiOES DrawTexxOES DrawTexsvOES DrawTexivOES DrawTexxvOES
DrawTexfOES DrawTexfvOES InvalidateFramebuffer FramebufferParameteriAPPLE GetFramebufferParameteriAPPLE
ResolveMultisampleFramebufferAPPLE CopyTextureLevelsAPPLE InvalidateSubFramebuffer""".split()
# What the engines do themselves (surface.h, offered.h), and what glengine_es.c does besides.
OWN = {"glTexImage2D": "image", "glBindTexture": "bind_texture", "glDeleteTextures": "delete_textures",
       "glBindFramebuffer": "bind_framebuffer", "glBindFramebufferEXT": "bind_framebuffer",
       "glFramebufferTexture2D": "framebuffer_texture", "glFramebufferTexture2DEXT": "framebuffer_texture",
       "glFramebufferRenderbuffer": "framebuffer_renderbuffer", "glFramebufferRenderbufferEXT": "framebuffer_renderbuffer",
       "glDeleteRenderbuffers": "delete_renderbuffers", "glDeleteRenderbuffersEXT": "delete_renderbuffers",
       "glRenderbufferStorage": "renderbuffer_storage", "glRenderbufferStorageEXT": "renderbuffer_storage",
       "glFlush": "flush", "glFinish": "finish", "glFlushRenderAPPLE": "flush", "glFinishRenderAPPLE": "finish",
       "glDeleteShader": "delete_object", "glDeleteProgram": "delete_object", "glDeleteObjectARB": "delete_object",
       "glGetString": "string", "glGetStringi": "string_at", "glGetIntegerv": "integers"}
OWN_ES = {"glResolveMultisampleFramebufferAPPLE": "resolve", "glCompressedTexImage2D": "compressed_image",
          "glCompressedTexSubImage2D": "compressed_part", "glTexStorage2D": "storage",
          "glTexStorage2DEXT": "storage"}


def read(name):
    text = open(f"{headers}/{name}", encoding="utf-8", errors="replace").read()
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


# "#define glAccum(op, value) (*CGL_MACRO_CONTEXT->disp.accum)(CGL_MACRO_CONTEXT->rend, op, value)"
names = {}
for name, entry in re.findall(r"#define\s+(gl\w+)\s*\([^)]*\)[\s\\]*[^#]*?disp\.(\w+)", read("CGLMacro.h")):
    names.setdefault(entry, []).append(name)


def derived(entry):
    """The function of an entry CGLMacro.h leaves out (most since OpenGL 3): get_floati_v, glGetFloati_v."""
    entry = re.sub(r"_i$", "i", entry.replace("attribl", "attrib_l").replace("_lpointer", "_l_pointer"))
    entry = entry.replace("internal_format", "internalformat")
    parts = re.sub(r"i_v(?=_|$)", "i%v", entry).split("_")
    return "gl" + "".join(p[:1].upper() + p[1:] for p in parts).replace("%", "_")


table = re.search(r"struct\s+__GLIFunctionDispatchRec\s*\{(.*?)\n\s*\}", read("gliDispatch.h"), re.S).group(1)
entries = re.findall(r"([\w\s*]+?)\(\s*\*\s*(\w+)\s*\)\s*\((.*?)\)\s*;", table, re.S)
# The functions that draw, before which the engine is told (surface.h, draws).
DRAWS = re.compile(r"gl(Draw(?!Buffer)|MultiDraw|MultiMode|Clear(ARB|Buffer|$)|Blit|Begin$|CallList|CopyPixels|Bitmap|Rect)")
SUFFIX = re.compile(r"(ARB|EXT|APPLE|NV|ATI|SGIS|SGI|IBM|OES)$")

prototypes = {}
if khronos:
    for header in ("GLES/gl.h", "GLES/glext.h", "GLES2/gl2.h", "GLES2/gl2ext.h", "GLES3/gl32.h"):
        text = open(f"{khronos[0]}/{header}", encoding="utf-8").read()
        for kind, name, args in re.findall(r"(?:GL_APICALL|GL_API)\s+(.*?)\s*(?:GL_)?APIENTRY\s+(gl\w+)\s*\((.*?)\)\s*;", text, re.S):
            prototypes.setdefault(name, (kind, name, "" if args.strip() == "void" else args))
    entries[ES_AT:ES_AT] = [("void", "gl" + name, "") for name in ES]
    names.update({"gl" + name: ["gl" + name] for name in ES})


def of_es(entry):
    """The entry's prototype in OpenGL ES, under the first of its names that has one there."""
    known = names.get(entry) or [derived(entry)]
    for name in (n + s for n in [*known, *(SUFFIX.sub("", k) for k in known)] for s in ("", "OES", "EXT", "APPLE")):
        if name in prototypes:
            names[entry] = [*dict.fromkeys([name, *known])]
            return prototypes[name]
    return None


if khronos:
    OWN.update(OWN_ES)
body, fill, unknown, missed = [], [], [], set(OWN.values())
for place, (kind, entry, args) in enumerate(entries):
    own = [OWN[n] for n in names.get(entry) or [derived(entry)] if n in OWN]
    if own:
        fill.append(f"  table[{place}] = (void*){own[0]};")
        missed.discard(own[0])
        continue
    if khronos:
        found = of_es(entry)
        if not found:  # a function no program of iOS can call, or one Mesa has not
            continue
        kind, _, args = found
        args = "context" + (", " + args if args else "")
    kind = " ".join(kind.split())
    if entry in ("swap_APPLE",):
        fill.append(f"  table[{place}] = (void*)swap;")
        continue
    if entry not in names:
        names[entry] = [derived(entry)]
        unknown.append(names[entry][0])
    args = [" ".join(a.split()) for a in args.split(",")][1:]  # but the context
    types, pass_on = [], []
    for i, arg in enumerate(args):
        m = re.match(r"(.*?)(\w+)?\s*((?:\[\w*\])*)$", arg)
        kind_of, last = m.group(1).strip(), m.group(2)
        # "GLenum" alone has no name, "const GLvoid *" neither
        if not kind_of or kind_of in ("const", "unsigned", "signed"):
            kind_of, last = f"{kind_of} {last}".strip(), None
        kind_of += "*" * len(re.findall(r"\[", m.group(3)))
        types.append(kind_of)
        pass_on.append(f"a{i}")
    # Apple's GLhandleARB is a pointer, Mesa's a name.
    mesa = ["uint32_t" if t == "GLhandleARB" else t for t in types]
    given = [f"(uint32_t)(uintptr_t){a}" if t == "GLhandleARB" else a for t, a in zip(types, pass_on)]
    params = "".join(f", {t} {a}" for t, a in zip(types, pass_on))
    call = f"(({'uint32_t' if kind == 'GLhandleARB' else kind}(*)({', '.join(mesa) or 'void'}))g_mesa[{place}])({', '.join(given)})"
    value = "return " if kind != "void" else ""
    if kind == "GLhandleARB":
        call = f"(GLhandleARB)(uintptr_t){call}"
    body.append(f"static {kind} call_{place}(struct gl* c{params}) {{ use(c); {'draws(c); ' if any(DRAWS.match(n) for n in names[entry]) else ''}{value}{call}; }}")
    tries = []
    for name in names[entry]:
        for n in (name, SUFFIX.sub("", name), SUFFIX.sub("", name) + "ARB", SUFFIX.sub("", name) + "EXT"):
            if n not in tries:
                tries.append(n)
    listed = ", ".join(f'"{n}"' for n in tries)
    fill.append(f"  if ((g_mesa[{place}] = find((const char*[]){{{listed}, NULL}}))) table[{place}] = (void*)call_{place};")

assert not missed, f"no entry for {missed}"
assert len(entries) > 500 and len(body) > (350 if khronos else 500), f"{len(entries)} entries, {len(body)} known: the headers changed"
with open(out, "w", encoding="utf-8") as f:
    f.write("// Made by gen_dispatch.py.\n")
    f.write(f"_Static_assert({len(entries)} <= kSlots, \"the table grew\");\n")
    f.write(f"static void* g_mesa[{len(entries)}];\n")
    f.write("static void* find(const char** names) {\n  for (; *names; names++) {\n"
            "    void* f = egl.proc(*names);\n    if (f) return f;\n  }\n  return NULL;\n}\n")
    f.write("\n".join(body) + "\n")
    f.write("static void fill(void** table) {\n" + "\n".join(fill) + "\n}\n")
print(f"gen_dispatch.py: {len(entries)} entries, {len(body)} of Mesa's; by their entry alone: {' '.join(unknown) or 'none'}")
