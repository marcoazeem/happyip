# Renders the post-bot's Wave clip on a transparent background, every other
# frame, from post-bot-rigged.blend: straight from the front, orthographic,
# in flat material colours (Workbench, no lighting), so the app can draw it
# cleanly in characters. Doesn't save the .blend.
import bpy, os, sys
from mathutils import Vector
out = sys.argv[sys.argv.index("--") + 1]
scene = bpy.context.scene
scene.render.engine = "BLENDER_WORKBENCH"
shading = scene.display.shading
shading.light = "FLAT"
shading.color_type = "MATERIAL"
shading.show_shadows = False
shading.show_cavity = False
shading.show_object_outline = False
scene.display_settings.display_device = "sRGB"
scene.view_settings.view_transform = "Standard"
scene.render.resolution_x = scene.render.resolution_y = 560
scene.render.film_transparent = True
scene.render.image_settings.file_format = "PNG"
scene.render.image_settings.color_mode = "RGBA"
# Workbench draws each material's viewport colour: take it from the shader.
for mat in bpy.data.materials:
    if not mat.use_nodes or not mat.node_tree:
        continue
    for node in mat.node_tree.nodes:
        if node.type == "BSDF_PRINCIPLED":
            mat.diffuse_color = tuple(node.inputs["Base Color"].default_value)
            break
        if node.type == "EMISSION":
            mat.diffuse_color = tuple(node.inputs["Color"].default_value)
            break
ob = bpy.data.objects
# HappyIP's post-bot has no antenna.
for name in ("Antenna", "AntennaTip"):
    if name in ob:
        ob[name].hide_render = True
if "Floor" in ob:
    ob["Floor"].hide_render = True
cam = scene.camera
target = Vector((0, 0, 2.95))
cam.location = (0, -20, 2.95)
cam.rotation_euler = (target - cam.location).to_track_quat("-Z", "Y").to_euler()
cam.data.type = "ORTHO"
cam.data.ortho_scale = 6.6
rig = next(o for o in ob if o.type == "ARMATURE")
for t in rig.animation_data.nla_tracks:
    t.mute = True
rig.animation_data.action = bpy.data.actions["Wave"]
for f in range(1, 49, 2):
    scene.frame_set(f)
    scene.render.filepath = os.path.join(out, f"Wave-{f:03d}.png")
    bpy.ops.render.render(write_still=True)
print("done")
